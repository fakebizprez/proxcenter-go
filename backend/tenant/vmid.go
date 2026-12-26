package tenant

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// VM ids a range may cover.
const (
	minVMID = 100
	maxVMID = 999_999_999
)

// ParseVMIDRange reads vmidRangeStart and vmidRangeEnd from a request body. set
// is false when neither is there, and the range is nil when both are null.
func ParseVMIDRange(body Row) (r *VMIDRange, set bool, err error) {
	start, hasStart := body["vmidRangeStart"]
	end, hasEnd := body["vmidRangeEnd"]
	if !hasStart && !hasEnd {
		return nil, false, nil
	}
	if hasStart && hasEnd && start == nil && end == nil {
		return nil, true, nil
	}
	a, ok1 := start.(float64)
	b, ok2 := end.(float64)
	switch {
	case !ok1 || !ok2 || a != math.Trunc(a) || b != math.Trunc(b):
		err = refuse(http.StatusBadRequest, "vmidRangeStart and vmidRangeEnd must both be integers, or both be null")
	case a < minVMID || b > maxVMID:
		err = refuse(http.StatusBadRequest, fmt.Sprintf("VMID range must be within %d-%d", minVMID, maxVMID))
	case a > b:
		err = refuse(http.StatusBadRequest, "vmidRangeStart must be less than or equal to vmidRangeEnd")
	default:
		return &VMIDRange{int(a), int(b)}, true, nil
	}
	return nil, false, err
}

// VMIDRange returns the range new guests of a tenant must use, or nil.
func (s *Store) VMIDRange(ctx context.Context, tenantID string) (*VMIDRange, error) {
	if tenantID == authz.DefaultTenant {
		return nil, nil
	}
	var r VMIDRange
	err := s.db.QueryRow(ctx, `SELECT vmid_range_start, vmid_range_end FROM tenants WHERE id = $1 AND operating_model IN ('msp', 'iaas')
		AND vmid_range_start IS NOT NULL AND vmid_range_end IS NOT NULL`, tenantID).Scan(&r.Start, &r.End)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the VM id range of a tenant: %w", err)
	}
	return &r, nil
}

// UsedVMIDs returns the VM ids in use on every cluster a tenant creates guests
// on, by anyone. unreachable names the connections that did not answer; the
// caller must then refuse, because Proxmox finds duplicates only in one cluster.
func (s *Store) UsedVMIDs(ctx context.Context, pve PVE, tenantID string) (used map[int]bool, unreachable []string, err error) {
	// Disabled vDCs count too: more clusters only make the check stricter.
	rows, err := s.db.Query(ctx, `SELECT c.id, c.name FROM "Connection" c LEFT JOIN tenants t ON t.id = $1
		WHERE c.type = 'pve' AND CASE WHEN t.operating_model = 'iaas'
			THEN c.id IN (SELECT connection_id FROM vdcs WHERE tenant_id = $1) ELSE c.tenant_id = $1 END ORDER BY c.name, c.id`, tenantID)
	if err != nil {
		return nil, nil, fmt.Errorf("list the clusters of a tenant: %w", err)
	}
	type cluster struct{ ID, Name string }
	clusters, err := pgx.CollectRows(rows, pgx.RowToStructByPos[cluster])
	if err != nil {
		return nil, nil, fmt.Errorf("list the clusters of a tenant: %w", err)
	}
	guests, failed := make([][]Guest, len(clusters)), make([]error, len(clusters))
	var wg sync.WaitGroup
	for i, c := range clusters {
		wg.Go(func() { guests[i], failed[i] = pve.Guests(ctx, c.ID) })
	}
	wg.Wait()
	used = map[int]bool{}
	for i, c := range clusters {
		if failed[i] != nil {
			unreachable = append(unreachable, c.Name)
		}
		for _, g := range guests[i] {
			used[g.VMID] = true
		}
	}
	return used, unreachable, nil
}

// LongestDeployment is how long it may take to make a guest from an image. One that
// is at it for longer broke off when its server stopped.
const LongestDeployment = time.Hour

// PromisedVMIDs returns the VM ids of guests that are being made from an image, on
// a connection or, when it is "", on all. Proxmox calls such an id free until the
// image is there, which can take minutes. A deployment that ended after since counts
// too: whoever asked Proxmox then may not have seen its guest.
func (s *Store) PromisedVMIDs(ctx context.Context, connection string, since time.Time) (map[int]bool, error) {
	rows, err := s.db.Query(ctx, `SELECT vmid FROM deployments WHERE created_at > $1 AND (completed_at IS NULL OR completed_at >= $2) AND ($3 = '' OR connection_id = $3)`,
		time.Now().UTC().Add(-LongestDeployment), since.UTC(), connection)
	if err != nil {
		return nil, fmt.Errorf("list the guests that are being made: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		return nil, fmt.Errorf("list the guests that are being made: %w", err)
	}
	promised := map[int]bool{}
	for _, vmid := range all {
		promised[vmid] = true
	}
	return promised, nil
}

// Free returns the lowest VM id of the range that is not used.
func (r VMIDRange) Free(used map[int]bool) (vmid int, ok bool) {
	for vmid := r.Start; vmid <= r.End; vmid++ {
		if !used[vmid] {
			return vmid, true
		}
	}
	return 0, false
}

// VMIDConflict returns the id and name of another tenant whose range overlaps this
// one, or "". except is the tenant being changed.
func (s *Store) VMIDConflict(ctx context.Context, r VMIDRange, except string) (id, name string, err error) {
	err = s.db.QueryRow(ctx, `SELECT id, name FROM tenants WHERE vmid_range_start <= $2 AND vmid_range_end >= $1 AND id <> $3
		ORDER BY id LIMIT 1`, r.Start, r.End, except).Scan(&id, &name)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", "", fmt.Errorf("compare VM id ranges: %w", err)
	}
	return id, name, nil
}

// CheckVMID refuses a VM id for a new guest that is outside the tenant's range
// or in use on one of its clusters.
func (s *Store) CheckVMID(ctx context.Context, pve PVE, tenantID string, vmid int) error {
	r, err := s.VMIDRange(ctx, tenantID)
	if err != nil || r == nil {
		return err
	}
	if vmid < r.Start || vmid > r.End {
		return refuse(http.StatusBadRequest, fmt.Sprintf("VMID must be within your tenant range %d-%d", r.Start, r.End))
	}
	used, unreachable, err := s.UsedVMIDs(ctx, pve, tenantID)
	if err != nil {
		return err
	}
	if len(unreachable) > 0 {
		return refuse(http.StatusServiceUnavailable, "Cannot verify VMID uniqueness across your clusters: connection(s) unreachable: "+strings.Join(unreachable, ", "))
	}
	if used[vmid] {
		return refuse(http.StatusConflict, fmt.Sprintf("VMID %d is already in use in your infrastructure", vmid))
	}
	return nil
}

// Suggested remembers for a minute that a VM id was offered to a tenant, so
// that the next offer differs.
func (s *Store) Suggested(tenantID string, vmid int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.suggested[tenantID] == nil {
		s.suggested[tenantID] = map[int]time.Time{}
	}
	s.suggested[tenantID][vmid] = time.Now().Add(time.Minute)
}

// AddSuggested adds the VM ids offered in the last minute to used.
func (s *Store) AddSuggested(tenantID string, used map[int]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for vmid, until := range s.suggested[tenantID] {
		if time.Now().After(until) {
			delete(s.suggested[tenantID], vmid)
		} else {
			used[vmid] = true
		}
	}
}
