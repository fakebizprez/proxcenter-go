package vdc

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// place names a vDC. The name is null once the vDC is gone.
type place struct {
	ID   string  `json:"id"`
	Name *string `json:"name"`
}

// move is a guest on its way from one vDC to another.
type move struct {
	ID         string            `json:"id"`
	GuestName  *string           `json:"guestName"`
	VMID       int               `json:"vmid"`
	TargetVMID int               `json:"targetVmid"`
	Status     string            `json:"status"`
	Origin     string            `json:"origin"`
	Source     place             `json:"sourceVdc"`
	Target     place             `json:"targetVdc"`
	From       string            `json:"sourceConnectionId"`
	To         string            `json:"targetConnectionId"`
	TargetNode *string           `json:"targetNode"`
	Error      *string           `json:"error"`
	Warnings   []json.RawMessage `json:"warnings"`
	Created    web.Time          `json:"createdAt"`
	Finished   *web.Time         `json:"finishedAt"`

	sourceNode string
	pools      []string // of the vDCs
}

// moves returns the newest moves the caller may see. A tenant sees its own,
// without the node, and only the sentence ProxCenter wrote about an error: the
// rest of it can name hosts of the provider.
//
// Node takes a grant on any object for a grant on all moves. Go shows a user
// the moves whose guest their grants reach, at either end.
func moves(c *api.Call, where string, args ...any) ([]move, error) {
	if _, err := c.Scope("vm.view"); err != nil {
		return nil, err
	}
	if err := c.Tenants.CheckTenant(c.Context(), c.TenantCaller()); err != nil {
		return nil, err
	}
	provider := c.Caller.Tenant == authz.DefaultTenant
	rows, err := c.DB.Query(c.Context(), `SELECT m.id, m.guest_name, m.vmid, m.target_vmid, m.status, m.origin, m.source_vdc_id, s.name, m.target_vdc_id, t.name,
			m.source_connection_id, m.target_connection_id, m.target_node, m.error, CASE WHEN jsonb_typeof(m.warnings) = 'array' THEN m.warnings ELSE '[]' END,
			m.created_at, m.finished_at, m.source_node, array_remove(ARRAY[s.pve_pool_name, t.pve_pool_name], NULL)
		FROM vdc_moves m LEFT JOIN vdcs s ON s.id = m.source_vdc_id LEFT JOIN vdcs t ON t.id = m.target_vdc_id
		WHERE ($1 OR m.tenant_id = $2) AND `+where+` ORDER BY m.created_at DESC`, append([]any{provider, c.Caller.Tenant}, args...)...)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (move, error) {
		var m move
		err := row.Scan(&m.ID, &m.GuestName, &m.VMID, &m.TargetVMID, &m.Status, &m.Origin, &m.Source.ID, &m.Source.Name, &m.Target.ID, &m.Target.Name,
			&m.From, &m.To, &m.TargetNode, &m.Error, &m.Warnings, &m.Created, &m.Finished, &m.sourceNode, &m.pools)
		return m, err
	})
	if err != nil {
		return nil, err
	}
	shown := []move{}
	if c.Caller.Kind == principal.Session {
		g, err := c.Grants()
		if err != nil {
			return nil, err
		}
		scopes := g.ScopesFor("vm.view")
		for _, m := range found {
			if showsMove(scopes, m) {
				shown = append(shown, m)
			}
		}
	} else if shown, err = apitoken.Filter(c.Context(), c.Tokens, c.Caller, found, func(m move) []string { return []string{m.From, m.To} }); err != nil {
		return nil, err
	}
	if !provider {
		for i := range shown {
			shown[i].TargetNode, shown[i].Error = nil, safeError(shown[i].Error)
		}
	}
	return shown, nil
}

// showsMove reports whether a grant covers the guest where it was or where it
// goes. The tags of a guest are not in the record of a move, so a grant on a tag
// shows nothing.
func showsMove(scopes []authz.Scope, m move) bool {
	for _, s := range scopes {
		conn, rest, _ := strings.Cut(s.Target, ":")
		node, guest, _ := strings.Cut(rest, ":")
		at := func(connection, onNode string, vmid int) bool {
			if conn == "" || conn != connection {
				return false
			}
			switch s.Type {
			case authz.ScopeConnection:
				return true
			case authz.ScopeNode:
				return node == onNode
			case authz.ScopeVM:
				_, id, _ := strings.Cut(guest, ":")
				return id == strconv.Itoa(vmid)
			}
			return false
		}
		targetNode := ""
		if m.TargetNode != nil {
			targetNode = *m.TargetNode
		}
		if s.Type == authz.ScopeGlobal || s.Type == authz.ScopePool && slices.Contains(m.pools, s.Target) || at(m.From, m.sourceNode, m.VMID) || at(m.To, targetNode, m.TargetVMID) {
			return true
		}
	}
	return false
}

// safeError keeps the part before the details, which follow ":" or "(".
func safeError(text *string) *string {
	if text == nil || *text == "" {
		return nil
	}
	s := *text
	if i := strings.IndexAny(s, ":("); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if n := len(s); n > 0 && (s[n-1] == ';' || s[n-1] == ',') {
		s = s[:n-1]
	}
	if s == "" {
		s = "The move failed"
	}
	return &s
}

// mostMoves is how many moves the list looks at.
const mostMoves = 50

func listMoves(c *api.Call) error {
	where := `true`
	if c.R.URL.Query().Get("active") == "1" {
		where = `m.status IN ('queued', 'copying', 'finalizing')`
	}
	found, err := moves(c, where)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{found[:min(len(found), mostMoves)]})
}

var moveID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func readMove(c *api.Call) error {
	if _, err := c.Scope("vm.view"); err != nil {
		return err
	}
	id := c.Param("moveId")
	if !moveID.MatchString(id) {
		return api.Refuse(http.StatusBadRequest, "Invalid move id")
	}
	found, err := moves(c, `m.id = $3`, id)
	if err != nil {
		return err
	}
	if len(found) == 0 {
		return api.Refuse(http.StatusNotFound, "Move not found")
	}
	return c.JSON(http.StatusOK, data{found[0]})
}
