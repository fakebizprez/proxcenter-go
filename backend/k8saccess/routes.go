package k8saccess

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/signin"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	checkEvery = 2 * time.Minute
	purgeEvery = time.Hour
)

// Register adds the routes, the relay and the work in the background.
func Register(k *api.Kit) {
	about := func(resource string) *audit.Route {
		return &audit.Route{Category: "k8s", ResourceType: resource, ResourceParam: "id"}
	}
	const cluster = "/api/v1/k8s/clusters/{id}"
	k.Path(cluster+"/user-access", map[string]api.Route{
		"GET":    {Do: showAccess},
		"POST":   {Do: askAccess, Audit: about("kubernetesUserAccess")},
		"DELETE": {Do: dropAccess, Audit: about("kubernetesUserAccess")},
	})
	k.Path(cluster+"/user-access/limits", map[string]api.Route{
		"GET": {Do: showLimits},
		"PUT": {Do: setLimit, Audit: about("kubernetesUserAccessLimit")},
	})
	k.Path(cluster+"/user-access/settings", map[string]api.Route{"PATCH": {Do: accessSettings, Audit: about("kubernetesUserAccessSettings")}})
	k.Path(cluster+"/relay", map[string]api.Route{
		"GET":    {Do: showToken},
		"POST":   {Do: askToken, Audit: about("kubernetesRelayToken")},
		"DELETE": {Do: dropToken, Audit: about("kubernetesRelayToken")},
	})
	k.Path(cluster+"/relay/sessions", map[string]api.Route{"GET": {Do: showSessions}})
	k.Path(cluster+"/relay/sessions/{tokenId}", map[string]api.Route{"DELETE": {Do: endSession, Audit: about("kubernetesRelayToken")}})
	k.Path(cluster+"/relay/settings", map[string]api.Route{"PATCH": {Do: relaySettings, Audit: about("kubernetesRelaySettings")}})
	k.Tree(relayPath, relayOf(k))

	every(k, checkEvery, checkEvery, "cannot check the kubectl accesses", checkAll)
	soon := make(chan struct{}, 1)
	k.OnChange(func(_, path string) {
		if changesRights(path) {
			select {
			case soon <- struct{}{}:
			default: // one is waiting, and will see this change too
			}
		}
	})
	k.Background(func(ctx context.Context) {
		for {
			select {
			case <-ctx.Done():
				return
			case <-soon:
				catchUp(ctx, k, which{}, "rights changed")
			}
		}
	})
	hold := lease.New(k.DB, k.Getenv, "k8s-relay-retention", 3*purgeEvery)
	k.Background(func(ctx context.Context) { <-ctx.Done(); hold.Release() })
	every(k, 90*time.Second, purgeEvery, "cannot remove old sessions of the kubectl relay", func(ctx context.Context, k *api.Kit) error {
		if ours, err := hold.Take(ctx); err != nil || !ours {
			return err
		}
		return purge(ctx, k)
	})
}

// changesRights reports whether a request can change who may do what: users,
// their sessions, roles and tenants, and a sign-in, which may bring other roles.
// It needs not be exact, because an access that is in step costs only a look
// into the database.
func changesRights(path string) bool {
	return slices.ContainsFunc([]string{"/api/v1/users", "/api/v1/rbac/", "/api/v1/tenants", "/api/v1/auth/", "/api/v1/admin/sessions", "/api/v1/admin/users/", "/api/auth/callback/"},
		func(prefix string) bool { return strings.HasPrefix(path, prefix) })
}

// every runs a job after some time and then again and again.
func every(k *api.Kit, first, again time.Duration, failed string, job func(context.Context, *api.Kit) error) {
	k.Background(func(ctx context.Context) {
		t := time.NewTimer(first)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if err := job(ctx, k); err != nil && ctx.Err() == nil {
				k.Log.Error(failed, "error", err)
			}
			t.Reset(again)
		}
	})
}

// person is the signed-in user behind a request.
type person struct {
	id, email string
	hash      *string // of the password, if there is one
	factor    bool    // has a second factor
}

// whoever finds the person of a call. An API token or a service account gets no
// credential for kubectl.
func whoever(c *api.Call) (person, error) {
	refusal := api.Refuse(http.StatusForbidden, "session_required")
	if c.Caller.Kind != principal.Session {
		return person{}, refusal
	}
	p := person{id: c.Caller.UserID}
	err := c.DB.QueryRow(c.Context(), `SELECT email, password, totp_enabled FROM users WHERE id = $1 AND enabled AND NOT service_account`, p.id).Scan(&p.email, &p.hash, &p.factor)
	if errors.Is(err, pgx.ErrNoRows) {
		return person{}, refusal
	}
	if p.hash != nil && *p.hash == "" {
		p.hash = nil
	}
	return p, err
}

// open finds the cluster and the person for a route everyone may use who sees
// something of the cluster.
func open(c *api.Call) (*k8s.Cluster, person, error) {
	cl, _, err := k8s.OpenScoped(c, k8s.View)
	if err != nil {
		return nil, person{}, err
	}
	p, err := whoever(c)
	return cl, p, err
}

// manages reports whether the caller administers a cluster.
func manages(c *api.Call, cluster string) (bool, error) {
	g, err := c.Grants()
	return err == nil && g.Can(k8s.Manage, authz.Resource{Kind: authz.KindK8sCluster, ID: cluster}), err
}

// private keeps an answer out of every cache.
func private(c *api.Call) { c.W.Header().Set("Cache-Control", "no-store") }

func orNull(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// held is what both ways to use kubectl show about the caller.
type held struct {
	Factor   bool    `json:"twoFactor"`
	Password bool    `json:"passwordRequired"`
	Grants   Grants  `json:"grants"`
	Limit    *string `json:"limit"`
	Manages  bool    `json:"canManage"`
}

func holds(c *api.Call, cl *k8s.Cluster, p person) (held, error) {
	h := held{Factor: p.factor, Password: p.hash != nil}
	var err error
	if h.Manages, err = manages(c, cl.ID); err != nil {
		return h, err
	}
	var limit string
	h.Grants, limit, err = forKubectl(c.Context(), c.Kit, p.id, cl.Tenant, cl.ID)
	h.Limit = orNull(limit)
	return h, err
}

// showAccess shows the caller's own access, and all of them to who manages the
// cluster. Node also takes the ones that ended out of the cluster here. In Go a
// read changes nothing: the regular check does it.
func showAccess(c *api.Call) error {
	cl, p, err := open(c)
	if err != nil {
		return err
	}
	h, err := holds(c, cl, p)
	if err != nil {
		return err
	}
	found, err := accesses(c.Context(), c.Kit, which{cluster: cl.ID})
	if err != nil {
		return err
	}
	var own *shown
	var all []shown
	if h.Manages {
		all = []shown{}
	}
	for _, a := range found {
		s := a.shown()
		if a.User == p.id {
			own = &s
		}
		if h.Manages {
			all = append(all, s)
		}
	}
	private(c)
	return c.JSON(http.StatusOK, struct {
		Enabled bool `json:"enabled"`
		Hours   int  `json:"ttlHours"`
		held
		Access   *shown  `json:"access"`
		Accesses []shown `json:"accesses"`
	}{cl.UserAccess, cl.UserAccessHours, h, own, all})
}

// Confirmed checks the password and the second factor that a signed-in person gives
// before something that cannot be taken back. code says what is wrong, or is empty.
func Confirmed(c *api.Call, body k8s.Object) (code string, status int, err error) {
	p, err := whoever(c)
	if _, refused := errors.AsType[*api.Refusal](err); refused {
		return "session_required", http.StatusForbidden, nil
	}
	if err != nil {
		return "", 0, err
	}
	if !p.factor {
		return "two_factor_required", http.StatusForbidden, nil
	}
	ok, err := signin.Reauthenticate(c.Context(), c, p.id, p.hash, body)
	if err == nil && !ok {
		return "reauth_failed", http.StatusUnauthorized, nil
	}
	return "", 0, err
}

// confirm checks that a person may ask for a credential and is who they say. A
// refusal leaves a row, and comes back as an error.
func confirm(c *api.Call, cl *k8s.Cluster, p person, entry audit.Entry) (refuse func(code string, status int) error, err error) {
	private(c)
	refuse = func(code string, status int) error {
		entry.Status, entry.Details = audit.Failure, map[string]any{"cluster": cl.Row.Name, "error": code}
		if err := k8s.Record(c, entry); err != nil {
			return err
		}
		return api.Refuse(status, code)
	}
	if !p.factor {
		return refuse, refuse("two_factor_required", http.StatusForbidden)
	}
	ok, err := signin.Reauthenticate(c.Context(), c, p.id, p.hash, k8s.Body(c))
	if err == nil && !ok {
		err = refuse("reauth_failed", http.StatusUnauthorized)
	}
	return refuse, err
}

func askAccess(c *api.Call) error {
	cl, p, err := open(c)
	if err != nil {
		return err
	}
	entry := audit.Entry{Action: "create", ResourceType: "kubernetesUserAccess", ResourceID: cl.ID + "/" + p.id, ResourceName: p.email}
	if !cl.UserAccess {
		private(c)
		entry.Status, entry.Details = audit.Failure, map[string]any{"cluster": cl.Row.Name, "error": "disabled"}
		if err := k8s.Record(c, entry); err != nil {
			return err
		}
		return api.Refuse(http.StatusForbidden, "disabled")
	}
	refuse, err := confirm(c, cl, p, entry)
	if err != nil {
		return err
	}
	config, a, err := give(c.Context(), c.Kit, cl, p.id, p.email)
	var no *clusterError
	switch {
	case errors.As(err, &no):
		if no.code == k8s.Forbidden {
			return refuse(k8s.Forbidden, http.StatusBadGateway)
		}
		return refuse(k8s.Unreachable, http.StatusBadGateway)
	case errors.Is(err, errNotEligible), errors.Is(err, errLimited), errors.Is(err, ErrNoRights):
		return refuse(err.Error(), http.StatusForbidden)
	case err != nil:
		return err
	}
	ends := web.Time{Time: a.Ends}
	entry.Status, entry.Details = audit.Success, map[string]any{"cluster": cl.Row.Name, "grants": a.Grants, "expiresAt": ends}
	if err := k8s.Record(c, entry); err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, struct {
		Config string   `json:"kubeconfig"`
		Name   string   `json:"name"`
		Ends   web.Time `json:"expiresAt"`
		Grants Grants   `json:"grants"`
	}{config, cl.Row.Name, ends, a.Grants})
}

// whose returns the user whose credential a request takes back: the caller, or
// anyone for who manages the cluster.
func whose(c *api.Call, cl *k8s.Cluster, p person) (user, reason string, err error) {
	user = c.R.URL.Query().Get("user")
	if user == "" || user == p.id {
		return p.id, "revoked by its user", nil
	}
	return user, "revoked by an administrator", k8s.Can(c, k8s.Manage, cl.ID)
}

func dropAccess(c *api.Call) error {
	cl, p, err := open(c)
	if err != nil {
		return err
	}
	user, reason, err := whose(c, cl, p)
	if err != nil {
		return err
	}
	s, err := step(c.Context(), c.Kit, which{cluster: cl.ID, user: user}, reason, true)
	if err != nil {
		return err
	}
	if s.Checked == 0 {
		return api.Refuse(http.StatusNotFound, "no_access")
	}
	return c.JSON(http.StatusOK, map[string]bool{"revoked": true, "pending": s.Failed > 0})
}

type limitShown struct {
	User    string   `json:"userId"`
	Email   string   `json:"userEmail"`
	Name    *string  `json:"userName"`
	Limit   string   `json:"limit"`
	By      *string  `json:"setBy"`
	Updated web.Time `json:"updatedAt"`
}

type candidate struct {
	ID    string  `json:"id"`
	Email string  `json:"email"`
	Name  *string `json:"name"`
}

// mostCandidates is how many people the page offers at most.
const mostCandidates = 500

func showLimits(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT l.user_id, u.email, u.name, l."limit", l.set_by, l.updated_at FROM k8s_user_access_limits l JOIN users u ON u.id = l.user_id
		WHERE l.cluster_id = $1 ORDER BY l.updated_at DESC, l.id`, cl.ID)
	if err != nil {
		return err
	}
	limits, err := pgx.CollectRows(rows, pgx.RowToStructByPos[limitShown])
	if err != nil {
		return err
	}
	for i := range limits {
		limits[i].Limit = known(limits[i].Limit)
	}
	rows, err = c.DB.Query(c.Context(), `SELECT u.id, u.email, u.name FROM user_tenants t JOIN users u ON u.id = t.user_id
		WHERE t.tenant_id = $1 AND u.enabled AND NOT u.service_account ORDER BY u.email LIMIT $2`, cl.Tenant, mostCandidates)
	if err != nil {
		return err
	}
	members, err := pgx.CollectRows(rows, pgx.RowToStructByPos[candidate])
	if err != nil {
		return err
	}
	seeing := []candidate{}
	for _, m := range members {
		g, err := authz.Load(c.Context(), c.DB, m.ID, cl.Tenant, time.Now())
		if err != nil {
			return err
		}
		s, err := k8s.UserScope(c.Context(), c.DB, g, cl.Tenant, k8s.View, cl.ID)
		if err != nil {
			return err
		}
		if s.All || len(s.Namespaces()) > 0 {
			seeing = append(seeing, m)
		}
	}
	private(c)
	return c.JSON(http.StatusOK, map[string]any{"limits": append([]limitShown{}, limits...), "candidates": seeing})
}

func setLimit(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	body := k8s.Body(c)
	user, limit := k8s.Text(body, "userId"), k8s.Text(body, "limit")
	if v, given := body["limit"]; user == "" || !given || v != nil && limit != limitRead && limit != limitNone {
		return api.Refuse(http.StatusBadRequest, "invalid_limit")
	}
	var email string
	err = c.DB.QueryRow(c.Context(), `SELECT u.email FROM users u JOIN user_tenants t ON t.user_id = u.id WHERE u.id = $1 AND t.tenant_id = $2 AND NOT u.service_account`, user, cl.Tenant).Scan(&email)
	if errors.Is(err, pgx.ErrNoRows) {
		return api.Refuse(http.StatusNotFound, "user_not_found")
	}
	if err != nil {
		return err
	}
	before, err := limitOf(c.Context(), c.Kit, cl.ID, user)
	if err != nil {
		return err
	}
	reason := "kubectl ceiling changed"
	if limit == "" {
		_, err = c.DB.Exec(c.Context(), `DELETE FROM k8s_user_access_limits WHERE cluster_id = $1 AND user_id = $2`, cl.ID, user)
	} else {
		_, err = c.DB.Exec(c.Context(), `INSERT INTO k8s_user_access_limits (id, tenant_id, cluster_id, user_id, "limit", set_by, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (cluster_id, user_id) DO UPDATE SET "limit" = $5, set_by = $6, updated_at = $7`, ids.CUID(), cl.Tenant, cl.ID, user, limit, c.Caller.UserID, now())
	}
	if err != nil {
		return err
	}
	if limit == limitNone {
		reason = "kubectl access turned off by an administrator"
	}
	s, err := step(c.Context(), c.Kit, which{cluster: cl.ID, user: user}, reason, limit == limitNone)
	if err != nil {
		return err
	}
	status := audit.Success
	if s.Failed > 0 {
		status = audit.Failure
	}
	if err := k8s.Record(c, audit.Entry{
		Action: "update", ResourceType: "kubernetesUserAccessLimit", ResourceID: cl.ID + "/" + user, ResourceName: email, Status: status, Tenant: cl.Tenant,
		Details: map[string]any{"cluster": cl.Row.Name, "from": orNull(before), "to": orNull(limit), "synced": s.Checked, "pending": s.Failed},
	}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"userId": user, "limit": orNull(limit), "pending": s.Failed > 0})
}

// between reads a whole number from low to high.
func between(v any, low, high int) (*int, bool) {
	number, _ := v.(json.Number)
	f, err := number.Float64()
	n := int(f)
	return &n, err == nil && float64(n) == f && n >= low && n <= high
}

// changes reads the body of a request that changes settings.
func changes(c *api.Call, days bool) (enabled *bool, hours, kept *int, err error) {
	body := k8s.Body(c)
	invalid := func(code string) error { return api.Refuse(http.StatusBadRequest, code) }
	if v, given := body["enabled"]; given {
		on, ok := v.(bool)
		if !ok {
			return nil, nil, nil, invalid("invalid_settings")
		}
		enabled = &on
	}
	if v, given := body["ttlHours"]; given {
		n, ok := between(v, 1, 24)
		if !ok {
			return nil, nil, nil, invalid("invalid_ttl")
		}
		hours = n
	}
	if v, given := body["retentionDays"]; given && days {
		n, ok := between(v, 1, 365)
		if !ok {
			return nil, nil, nil, invalid("invalid_retention")
		}
		kept = n
	}
	if enabled == nil && hours == nil && kept == nil {
		err = invalid("invalid_settings")
	}
	return enabled, hours, kept, err
}

func or[T any](p *T, v T) T {
	if p != nil {
		return *p
	}
	return v
}

func accessSettings(c *api.Call) error {
	if err := k8s.Can(c, k8s.Manage, c.Param("id")); err != nil {
		return err
	}
	enabled, hours, _, err := changes(c, false)
	if err != nil {
		return err
	}
	cl, err := k8s.Load(c, c.Param("id"))
	if err != nil {
		return err
	}
	if _, err := c.DB.Exec(c.Context(), `UPDATE kubernetes_clusters SET user_access_enabled = coalesce($2, user_access_enabled), user_access_ttl_hours = coalesce($3, user_access_ttl_hours), updated_at = $4 WHERE id = $1`,
		cl.ID, enabled, hours, now()); err != nil {
		return err
	}
	from := map[string]any{"enabled": cl.UserAccess, "ttlHours": cl.UserAccessHours}
	to := map[string]any{"enabled": or(enabled, cl.UserAccess), "ttlHours": or(hours, cl.UserAccessHours)}
	details, answer := map[string]any{"from": from, "to": to}, map[string]any{"enabled": to["enabled"], "ttlHours": to["ttlHours"]}
	if cl.UserAccess && !or(enabled, true) {
		s, err := Closed(c.Context(), c.Kit, cl.ID, "personal accesses turned off")
		if err != nil {
			return err
		}
		for _, m := range []map[string]any{details, answer} {
			m["revoked"], m["revokePending"] = s.Checked, s.Failed
		}
	}
	if err := k8s.Record(c, audit.Entry{Action: "update", ResourceType: "kubernetesUserAccessSettings", ResourceID: cl.ID, ResourceName: cl.Row.Name, Details: details}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, answer)
}

func showToken(c *api.Call) error {
	cl, p, err := open(c)
	if err != nil {
		return err
	}
	h, err := holds(c, cl, p)
	if err != nil {
		return err
	}
	own, err := liveTokens(c.Context(), c.Kit, cl.ID, p.id)
	if err != nil {
		return err
	}
	var mine *heldToken
	if len(own) > 0 {
		mine = &own[0]
	}
	var all []heldToken
	if h.Manages {
		if all, err = liveTokens(c.Context(), c.Kit, cl.ID, ""); err != nil {
			return err
		}
	}
	private(c)
	return c.JSON(http.StatusOK, struct {
		Enabled bool `json:"enabled"`
		Hours   int  `json:"ttlHours"`
		Days    int  `json:"retentionDays"`
		HTTPS   bool `json:"https"`
		held
		Token  *heldToken  `json:"token"`
		Tokens []heldToken `json:"tokens"`
	}{cl.Relay, cl.RelayHours, cl.RelayDays, publicOrigin(c.Kit) != "", h, mine, all})
}

func askToken(c *api.Call) error {
	cl, p, err := open(c)
	if err != nil {
		return err
	}
	entry := audit.Entry{Action: "create", ResourceType: "kubernetesRelayToken", ResourceID: cl.ID + "/" + p.id, ResourceName: p.email}
	origin := publicOrigin(c.Kit)
	early := func(code string, status int) error {
		private(c)
		entry.Status, entry.Details = audit.Failure, map[string]any{"cluster": cl.Row.Name, "error": code}
		if err := k8s.Record(c, entry); err != nil {
			return err
		}
		return api.Refuse(status, code)
	}
	if !cl.Relay {
		return early("disabled", http.StatusForbidden)
	}
	if origin == "" {
		return early("https_required", http.StatusConflict)
	}
	refuse, err := confirm(c, cl, p, entry)
	if err != nil {
		return err
	}
	grants, limit, err := forKubectl(c.Context(), c.Kit, p.id, cl.Tenant, cl.ID)
	switch {
	case err != nil:
		return err
	case limit == limitNone:
		return refuse("limited", http.StatusForbidden)
	case grants.Empty():
		return refuse("no_rights", http.StatusForbidden)
	}
	token, start, at, err := newToken(c.Context(), c.Kit, cl, p.id, p.email)
	if err != nil {
		return err
	}
	config, err := relayConfig(c.Context(), c.Kit, origin, cl, token)
	if err != nil {
		return err
	}
	ends := web.Time{Time: at}
	entry.Status, entry.Details = audit.Success, map[string]any{"cluster": cl.Row.Name, "prefix": start, "expiresAt": ends}
	if err := k8s.Record(c, entry); err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, struct {
		Config string   `json:"kubeconfig"`
		Name   string   `json:"name"`
		Ends   web.Time `json:"expiresAt"`
	}{config, cl.Row.Name, ends})
}

func dropToken(c *api.Call) error {
	cl, p, err := open(c)
	if err != nil {
		return err
	}
	user, reason, err := whose(c, cl, p)
	if err != nil {
		return err
	}
	return takeBack(c, cl, tokens{cluster: cl.ID, tenant: cl.Tenant, user: user}, reason, p.email, user, "", api.Refuse(http.StatusNotFound, "no_token"))
}

// takeBack takes tokens back and answers how many calls that ended.
func takeBack(c *api.Call, cl *k8s.Cluster, w tokens, reason, by, resource, name string, nothing error) error {
	revoked, ended, err := revokeTokens(c.Context(), c.Kit, w, reason, by)
	if err != nil {
		return err
	}
	if revoked == 0 {
		return nothing
	}
	if err := k8s.Record(c, audit.Entry{
		Action: "delete", ResourceType: "kubernetesRelayToken", ResourceID: cl.ID + "/" + resource, ResourceName: name,
		Details: map[string]any{"cluster": cl.Row.Name, "callsEnded": ended},
	}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"revoked": true, "callsEnded": ended})
}

func showSessions(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	past := q.Get("state") == "past"
	page := max(0, leading(q.Get("page"), 0))
	size := leading(q.Get("pageSize"), 25)
	if size <= 0 {
		size = 25
	}
	total, list, err := relaySessions(c.Context(), c.Kit, cl.ID, past, page, min(size, 100))
	if err != nil {
		return err
	}
	state := "active"
	if past {
		state = "past"
	}
	private(c)
	return c.JSON(http.StatusOK, map[string]any{"enabled": cl.Relay, "retentionDays": cl.RelayDays, "state": state, "page": page, "total": total, "sessions": list})
}

// leading reads the whole number a text starts with, as parseInt does.
func leading(s string, otherwise int) int {
	end := 0
	for end < len(s) && (s[end] >= '0' && s[end] <= '9' || end == 0 && s[0] == '-') {
		end++
	}
	n, err := strconv.ParseInt(s[:end], 10, 32)
	if err != nil {
		return otherwise
	}
	return int(n)
}

func endSession(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	id := c.Param("tokenId")
	var email string
	err = c.DB.QueryRow(c.Context(), `SELECT user_email FROM k8s_relay_tokens WHERE id = $1 AND cluster_id = $2 AND tenant_id = $3`, id, cl.ID, cl.Tenant).Scan(&email)
	if errors.Is(err, pgx.ErrNoRows) {
		return api.Refuse(http.StatusNotFound, "no_token")
	}
	if err != nil {
		return err
	}
	return takeBack(c, cl, tokens{id: id, cluster: cl.ID, tenant: cl.Tenant}, "revoked by an administrator", c.Caller.Email, id, email, api.Refuse(http.StatusConflict, "not_active"))
}

func relaySettings(c *api.Call) error {
	if err := k8s.Can(c, k8s.Manage, c.Param("id")); err != nil {
		return err
	}
	enabled, hours, days, err := changes(c, true)
	if err != nil {
		return err
	}
	cl, err := k8s.Load(c, c.Param("id"))
	if err != nil {
		return err
	}
	entry := audit.Entry{Action: "update", ResourceType: "kubernetesRelaySettings", ResourceID: cl.ID, ResourceName: cl.Row.Name}
	if !cl.Relay && or(enabled, false) {
		why, err := turnOn(c.Context(), c.Kit, cl)
		if err != nil {
			return err
		}
		if why != "" {
			entry.Status, entry.Error, entry.Details = audit.Failure, why, map[string]any{"to": map[string]any{"enabled": true}}
			if err := k8s.Record(c, entry); err != nil {
				return err
			}
			status := http.StatusBadGateway
			if why == mayNotImpersonate {
				status = http.StatusConflict
			}
			return api.Refuse(status, why)
		}
	}
	view := func(on bool, hours, days int) map[string]any {
		return map[string]any{"enabled": on, "ttlHours": hours, "retentionDays": days}
	}
	on, h, d := or(enabled, cl.Relay), or(hours, cl.RelayHours), or(days, cl.RelayDays)
	answer := view(on, h, d)
	entry.Details = map[string]any{"from": view(cl.Relay, cl.RelayHours, cl.RelayDays), "to": view(on, h, d)}
	if cl.Relay && !on {
		revoked, removed, err := turnOff(c.Context(), c.Kit, cl)
		if err != nil {
			return err
		}
		for _, m := range []map[string]any{entry.Details, answer} {
			m["revoked"], m["bindingsRemoved"] = revoked, removed
		}
	}
	if hours != nil || days != nil {
		if _, err := c.DB.Exec(c.Context(), `UPDATE kubernetes_clusters SET relay_ttl_hours = $2, relay_retention_days = $3, updated_at = $4 WHERE id = $1`, cl.ID, h, d, now()); err != nil {
			return err
		}
	}
	if err := k8s.Record(c, entry); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, answer)
}
