package k8saccess

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// The states of an access. A pending one could not be told to its cluster yet,
// and the regular check tries again.
const (
	active        = "active"
	syncPending   = "sync_pending"
	revokePending = "revoke_pending"
)

// access is a personal access as the database has it.
type access struct {
	ID, Tenant, Cluster, User, Email, Account string
	Grants                                    Grants
	State                                     string
	Error                                     *string
	Issued, Ends                              time.Time
}

const accessColumns = `id, tenant_id, cluster_id, user_id, user_email, service_account, grants, state, last_error, issued_at, expires_at`

// which picks accesses. Empty fields pick all.
type which struct {
	cluster, user string
}

func accesses(ctx context.Context, k *api.Kit, w which) ([]access, error) {
	rows, err := k.DB.Query(ctx, `SELECT `+accessColumns+` FROM k8s_user_accesses
		WHERE ($1 = '' OR cluster_id = $1) AND ($2 = '' OR user_id = $2) ORDER BY issued_at DESC, id`, w.cluster, w.user)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[access])
	for i := range found {
		found[i].Grants = found[i].Grants.clean()
	}
	return found, err
}

// shown is an access in an answer.
type shown struct {
	User   string   `json:"userId"`
	Email  string   `json:"userEmail"`
	Grants Grants   `json:"grants"`
	State  string   `json:"state"`
	Error  *string  `json:"lastError"`
	Issued web.Time `json:"issuedAt"`
	Ends   web.Time `json:"expiresAt"`
}

func (a access) shown() shown {
	if a.State != syncPending && a.State != revokePending {
		a.State = active
	}
	return shown{a.User, a.Email, a.Grants, a.State, a.Error, web.Time{Time: a.Issued}, web.Time{Time: a.Ends}}
}

// Summary counts the accesses that were looked at, and those whose cluster could
// not be told.
type Summary struct{ Checked, Failed int }

// turns lets one change at a time work on the accounts of a cluster. Otherwise
// the regular check could take a new account for one that nobody has.
type turns struct {
	mu sync.Mutex
	of map[string]*sync.Mutex
}

func turn(k *api.Kit, cluster string) *sync.Mutex {
	t := api.Shared(k, func() *turns { return &turns{of: map[string]*sync.Mutex{}} })
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.of[cluster] == nil {
		t.of[cluster] = &sync.Mutex{}
	}
	return t.of[cluster]
}

// atOnce runs f for each item, a few at a time.
func atOnce[T any](items []T, f func(T)) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, item := range items {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			f(item)
		})
	}
	wg.Wait()
}

// step brings accesses in step with the rights of their users, now. With
// revoke, it takes them away.
func step(ctx context.Context, k *api.Kit, w which, reason string, revoke bool) (Summary, error) {
	found, err := accesses(ctx, k, w)
	if err != nil || len(found) == 0 {
		return Summary{}, err
	}
	if revoke {
		// Stored first: when the server stops half way, the check goes on with it.
		var picked []string
		for i := range found {
			found[i].State = revokePending
			picked = append(picked, found[i].ID)
		}
		if _, err := k.DB.Exec(ctx, `UPDATE k8s_user_accesses SET state = $2, updated_at = $3 WHERE id = ANY($1)`, picked, revokePending, now()); err != nil {
			return Summary{}, err
		}
	}
	var (
		mu sync.Mutex
		s  = Summary{Checked: len(found)}
	)
	atOnce(found, func(a access) {
		ok, err := stepOne(ctx, k, a, reason)
		if err != nil {
			k.Log.Error("cannot bring a kubectl access in step", "cluster", a.Cluster, "error", err)
		}
		if !ok {
			mu.Lock()
			s.Failed++
			mu.Unlock()
		}
	})
	return s, nil
}

func now() time.Time { return time.Now().UTC() }

// eligible reports whether a user may have an access at all: a person who is
// enabled and has a second factor.
func eligible(ctx context.Context, k *api.Kit, user string) (ok bool, err error) {
	err = k.DB.QueryRow(ctx, `SELECT enabled AND NOT service_account AND totp_enabled FROM users WHERE id = $1`, user).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return ok, err
}

// stepOne reports whether the cluster now has what ProxCenter says.
func stepOne(ctx context.Context, k *api.Kit, a access, reason string) (bool, error) {
	mu := turn(k, a.Cluster)
	mu.Lock()
	defer mu.Unlock()

	// Someone may have got a new access while this one waited for its turn.
	drop := func() error {
		_, err := k.DB.Exec(ctx, `DELETE FROM k8s_user_accesses WHERE id = $1 AND issued_at = $2`, a.ID, a.Issued)
		return err
	}
	var same bool
	if err := k.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM k8s_user_accesses WHERE id = $1 AND issued_at = $2)`, a.ID, a.Issued).Scan(&same); err != nil || !same {
		return err == nil, err
	}
	cl, err := k8s.Find(ctx, k, a.Tenant, a.Cluster)
	if errors.Is(err, k8s.ErrNoCluster) {
		return true, drop()
	}
	if err != nil {
		return false, err
	}
	want := none()
	if a.State != revokePending && a.Ends.After(time.Now()) && cl.UserAccess {
		ok, err := eligible(ctx, k, a.User)
		if err != nil {
			return false, err
		}
		if ok {
			if want, _, err = forKubectl(ctx, k, a.User, a.Tenant, a.Cluster); err != nil {
				return false, err
			}
		}
	}
	if !want.Empty() && a.State == active && want.equal(a.Grants) {
		return true, nil
	}
	client, err := cl.Client()
	action, pending, details := "update", syncPending, map[string]any{"reason": reason}
	if want.Empty() {
		action, pending = "delete", revokePending
		if err == nil {
			err = removeAccount(ctx, client, a.Account)
		}
	} else if err == nil {
		err = reconcile(ctx, client, a.Account, want)
	}
	status := audit.Success
	stored := err
	switch {
	case err != nil:
		code := k8s.Code(err)
		status, details["error"] = audit.Failure, code
		_, stored = k.DB.Exec(ctx, `UPDATE k8s_user_accesses SET state = CASE state WHEN $5 THEN $5 ELSE $3 END, last_error = $4, updated_at = $6 WHERE id = $1 AND issued_at = $2`,
			a.ID, a.Issued, pending, code, revokePending, now())
	case want.Empty():
		stored = drop()
	default:
		details["grants"] = want
		// One that was revoked meanwhile stays revoked.
		_, stored = k.DB.Exec(ctx, `UPDATE k8s_user_accesses SET grants = $3, state = $4, last_error = NULL, updated_at = $6 WHERE id = $1 AND issued_at = $2 AND state <> $5`,
			a.ID, a.Issued, want, active, revokePending, now())
	}
	record(ctx, k, a, cl.Row.Name, action, status, details)
	return err == nil && stored == nil, stored
}

// record writes a row of the audit log about an access. It goes to the tenant
// of the cluster, whoever caused the change.
func record(ctx context.Context, k *api.Kit, a access, cluster, action, status string, details map[string]any) {
	details["cluster"] = cluster
	if _, err := k.Audit.Record(ctx, audit.Entry{
		Action: action, Category: "k8s", ResourceType: "kubernetesUserAccess", ResourceID: a.Cluster + "/" + a.User, ResourceName: a.Email,
		Status: status, Tenant: a.Tenant, Details: details,
	}); err != nil {
		k.Log.Error("cannot record a change of a kubectl access", "cluster", a.Cluster, "error", err)
	}
}

// Closed takes away every personal access of a cluster that leaves ProxCenter or
// no longer offers them.
func Closed(ctx context.Context, k *api.Kit, cluster, reason string) (Summary, error) {
	return step(ctx, k, which{cluster: cluster}, reason, true)
}

// ProjectsChanged brings the accesses of a cluster in step after a change of its
// projects or their namespaces. What cannot be done now is left for the regular
// check, so there is nothing to report.
func ProjectsChanged(ctx context.Context, k *api.Kit, cluster string) {
	catchUp(ctx, k, which{cluster: cluster}, "project changed")
}

// PlatformChanged does the same for every cluster, after a change of the pod
// access setting.
func PlatformChanged(ctx context.Context, k *api.Kit) {
	catchUp(ctx, k, which{}, "platform setting changed")
}

func catchUp(ctx context.Context, k *api.Kit, w which, reason string) {
	if _, err := step(ctx, k, w, reason, false); err != nil {
		k.Log.Error("cannot bring the kubectl accesses in step", "error", err)
	}
}

// Reasons why someone gets no access. The text is the code of the answer.
var (
	errNotEligible = errors.New("not_eligible")
	errLimited     = errors.New("limited")
)

// give makes a personal access and returns its kubeconfig, which is kept
// nowhere.
func give(ctx context.Context, k *api.Kit, cl *k8s.Cluster, user, email string) (config string, a access, err error) {
	mu := turn(k, cl.ID)
	mu.Lock()
	defer mu.Unlock()
	if ok, err := eligible(ctx, k, user); err != nil {
		return "", a, err
	} else if !ok {
		return "", a, errNotEligible
	}
	grants, limit, err := forKubectl(ctx, k, user, cl.Tenant, cl.ID)
	switch {
	case err != nil:
		return "", a, err
	case limit == limitNone:
		return "", a, errLimited
	case grants.Empty():
		return "", a, ErrNoRights
	}
	client, err := cl.Client()
	var token string
	account := accountName(user)
	if err == nil {
		token, a.Ends, err = issue(ctx, client, account, email, grants, time.Duration(cl.UserAccessHours)*time.Hour)
	}
	if err != nil {
		// The one from before may be half gone, so the check takes it away.
		_, stored := k.DB.Exec(ctx, `UPDATE k8s_user_accesses SET state = $3, last_error = $4, updated_at = $5 WHERE cluster_id = $1 AND user_id = $2`,
			cl.ID, user, revokePending, k8s.Code(err), now())
		return "", a, errors.Join(&clusterError{k8s.Code(err)}, stored)
	}
	a.Grants, a.Issued = grants, now()
	_, err = k.DB.Exec(ctx, `INSERT INTO k8s_user_accesses (id, tenant_id, cluster_id, user_id, user_email, service_account, grants, state, issued_at, expires_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $9)
		ON CONFLICT (cluster_id, user_id) DO UPDATE SET tenant_id = $2, user_email = $5, service_account = $6, grants = $7, state = $8, last_error = NULL, issued_at = $9, expires_at = $10, updated_at = $9`,
		ids.CUID(), cl.Tenant, cl.ID, user, email, account, grants, active, a.Issued, a.Ends)
	if err != nil {
		_ = removeAccount(context.WithoutCancel(ctx), client, account) // nobody knows the token
		return "", a, err
	}
	cred := cl.Credential
	cred.Kind, cred.Secret, cred.Context = k8s.Token, token, cl.Row.Name
	return cred.Kubeconfig(), a, nil
}

// clusterError is the code of a cluster that did not do what was asked.
type clusterError struct{ code string }

func (e *clusterError) Error() string { return "the cluster refused: " + e.code }

// enforceCluster makes a cluster hold exactly the accesses ProxCenter knows, and
// reports whether it could.
func enforceCluster(ctx context.Context, k *api.Kit, id string) (bool, error) {
	mu := turn(k, id)
	mu.Lock()
	defer mu.Unlock()
	var tenant string
	if err := k.DB.QueryRow(ctx, `SELECT tenant_id FROM kubernetes_clusters WHERE id = $1`, id).Scan(&tenant); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			err = nil
		}
		return err == nil, err
	}
	cl, err := k8s.Find(ctx, k, tenant, id)
	if err != nil {
		return false, err
	}
	have, err := accesses(ctx, k, which{cluster: id})
	if err != nil {
		return false, err
	}
	want := map[string]Grants{}
	for _, a := range have {
		if a.State == revokePending || !a.Ends.After(time.Now()) {
			continue
		}
		if a.State == syncPending { // never what the user had before
			if a.Grants, _, err = forKubectl(ctx, k, a.User, a.Tenant, id); err != nil {
				return false, err
			}
		}
		want[a.Account] = a.Grants
	}
	client, err := cl.Client()
	if err != nil {
		return false, nil
	}
	d, err := enforce(ctx, client, want)
	if err != nil {
		return false, nil
	}
	for _, a := range have {
		if !slices.Contains(d.missing, a.Account) {
			continue
		}
		if _, err := k.DB.Exec(ctx, `DELETE FROM k8s_user_accesses WHERE id = $1 AND issued_at = $2`, a.ID, a.Issued); err != nil {
			return false, err
		}
		record(ctx, k, a, cl.Row.Name, "delete", audit.Success, map[string]any{"reason": "account removed in the cluster"})
	}
	if d.any() {
		k.Log.Warn("someone changed the kubectl accesses in a cluster, put back", "cluster", id,
			"bindings", len(d.Restored), "foreign", len(d.Foreign), "secrets", len(d.Secrets), "accounts", len(d.Orphans))
		list := func(s []string) []string { return append([]string{}, s...) }
		_, err = k.Audit.Record(ctx, audit.Entry{
			Action: "update", Category: "k8s", ResourceType: "kubernetesUserAccessDrift", ResourceID: id, ResourceName: cl.Row.Name, Tenant: tenant,
			Status: audit.Failure, Error: "RBAC of the personal kubectl accesses changed outside ProxCenter, put back",
			Details: map[string]any{"restored": list(d.Restored), "foreignRemoved": list(d.Foreign), "tokenSecretsRemoved": list(d.Secrets), "orphansRemoved": list(d.Orphans)},
		})
	}
	return true, err
}

// checkAll is the regular check: first what ProxCenter says, then what each
// cluster holds. It covers what nobody announces, such as a role that ends by
// itself, and what a cluster could not be told before.
func checkAll(ctx context.Context, k *api.Kit) error {
	s, err := step(ctx, k, which{}, "periodic check", false)
	if err != nil {
		return err
	}
	rows, err := k.DB.Query(ctx, `SELECT cluster_id FROM k8s_user_accesses UNION SELECT id FROM kubernetes_clusters WHERE user_access_enabled`)
	if err != nil {
		return err
	}
	clusters, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var mu sync.Mutex
	atOnce(clusters, func(id string) {
		ok, err := enforceCluster(ctx, k, id)
		if err != nil {
			k.Log.Error("cannot check the kubectl accesses of a cluster", "cluster", id, "error", err)
		}
		if !ok || err != nil {
			mu.Lock()
			s.Failed++
			mu.Unlock()
		}
	})
	if s.Failed > 0 {
		k.Log.Warn("some kubectl accesses are not in step, the next check tries again", "failed", s.Failed)
	}
	return nil
}
