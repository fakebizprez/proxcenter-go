package tenants

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/idp"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// registerIdentity adds the routes with which a tenant manages its own identity
// provider. The tenant is that of the session, never one of the request.
func registerIdentity(k *api.Kit) {
	changed := &audit.Route{Category: "settings", ResourceType: "oidc"}
	k.Path("/api/v1/tenant/identity", map[string]api.Route{"GET": {Do: readIdentity}, "PUT": {Do: saveIdentity, Audit: changed}})
	k.Path("/api/v1/tenant/identity/test", map[string]api.Route{"POST": {Do: testIdentity, Audit: changed}})
}

type customer struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

// identityTenant returns the caller's tenant when it manages its own identity
// provider, which the provider opens for each tenant.
func identityTenant(c *api.Call) (customer, error) {
	var t customer
	if err := c.CanGlobally("admin.identity"); err != nil {
		return t, err
	}
	if err := c.Tenants.CheckTenant(c.Context(), c.TenantCaller()); err != nil {
		if refusal := (*tenant.Refusal)(nil); errors.As(err, &refusal) {
			return t, api.Refuse(http.StatusForbidden, "Forbidden")
		}
		return t, err
	}
	var open bool
	err := c.DB.QueryRow(c.Context(), `SELECT id, name, slug, oidc_self_service FROM tenants WHERE id = $1 AND id <> $2`, c.Caller.Tenant, authz.DefaultTenant).Scan(&t.ID, &t.Name, &t.Slug, &open)
	if errors.Is(err, pgx.ErrNoRows) {
		return t, api.Refuse(http.StatusNotFound, "Not found")
	}
	if err == nil && !open {
		err = api.Refuse(http.StatusForbidden, "The provider manages this tenant's identity provider")
	}
	return t, err
}

// tenantViewer is the role a user gets when nothing else says one.
const tenantViewer = "role_tenant_viewer"

// identity is the connection of a tenant to its identity provider.
type identity struct {
	Trusted       bool     `json:"trusted_endpoints"`
	Enabled       bool     `json:"enabled"`
	Name          string   `json:"provider_name"`
	Issuer        string   `json:"issuer_url"`
	ClientID      string   `json:"client_id"`
	Scopes        string   `json:"scopes"`
	Authorization string   `json:"authorization_url"`
	Token         string   `json:"token_url"`
	UserInfo      string   `json:"userinfo_url"`
	ClaimEmail    string   `json:"claim_email"`
	ClaimName     string   `json:"claim_name"`
	ClaimGroups   string   `json:"claim_groups"`
	Provision     bool     `json:"auto_provision"`
	DefaultRole   string   `json:"default_role"`
	LocalLogin    bool     `json:"show_local_login"`
	ForceSSO      bool     `json:"force_sso_redirect"`
	Strategy      string   `json:"group_mapping_strategy"`
	Domains       []string `json:"allowed_domains"`
	RequireGroup  bool     `json:"require_group"`
	HasSecret     bool     `json:"hasClientSecret"`

	mapping             []groupGrant
	proxy, proxyExcepts string
}

func newIdentity() identity {
	return identity{Name: "SSO", Scopes: "openid profile email", ClaimEmail: "email", ClaimName: "name", ClaimGroups: "groups", Provision: true, DefaultRole: tenantViewer, LocalLogin: true,
		Strategy: "first_match", Domains: []string{}}
}

func loadIdentity(ctx context.Context, db authz.Querier, id string) (i identity, found bool, err error) {
	var mapping, domains any
	i = newIdentity()
	usual := i
	err = db.QueryRow(ctx, `SELECT trusted_endpoints, enabled, provider_name, issuer_url, client_id, scopes, coalesce(authorization_url, ''), coalesce(token_url, ''), coalesce(userinfo_url, ''),
			claim_email, claim_name, coalesce(claim_groups, ''), auto_provision, default_role, show_local_login, force_sso_redirect, group_mapping_strategy, require_group,
			coalesce(client_secret_enc, '') <> '', group_role_mapping, allowed_domains, coalesce(proxy_url, ''), coalesce(proxy_bypass, '')
		FROM oidc_config WHERE id = $1`, id).Scan(&i.Trusted, &i.Enabled, &i.Name, &i.Issuer, &i.ClientID, &i.Scopes, &i.Authorization, &i.Token, &i.UserInfo,
		&i.ClaimEmail, &i.ClaimName, &i.ClaimGroups, &i.Provision, &i.DefaultRole, &i.LocalLogin, &i.ForceSSO, &i.Strategy, &i.RequireGroup, &i.HasSecret, &mapping, &domains, &i.proxy, &i.proxyExcepts)
	if errors.Is(err, pgx.ErrNoRows) {
		return usual, false, nil
	}
	if err != nil {
		return i, false, fmt.Errorf("read the identity provider of a tenant: %w", err)
	}
	i.Name, i.Scopes = cmp.Or(i.Name, usual.Name), cmp.Or(i.Scopes, usual.Scopes)
	i.ClaimEmail, i.ClaimName, i.ClaimGroups = cmp.Or(i.ClaimEmail, usual.ClaimEmail), cmp.Or(i.ClaimName, usual.ClaimName), cmp.Or(i.ClaimGroups, usual.ClaimGroups)
	i.DefaultRole, i.Strategy = cmp.Or(roleID(i.DefaultRole), tenantViewer), strategy(i.Strategy)
	i.mapping, i.Domains = parseMapping(mapping), parseDomains(domains)
	return i, true, nil
}

// lockIdentity waits for a change that runs, and keeps others out until the
// transaction ends.
func lockIdentity(ctx context.Context, tx pgx.Tx, id string) (identity, error) {
	if _, err := tx.Exec(ctx, `SELECT FROM oidc_config WHERE id = $1 FOR UPDATE`, id); err != nil {
		return identity{}, fmt.Errorf("lock the identity provider of a tenant: %w", err)
	}
	i, _, err := loadIdentity(ctx, tx, id)
	return i, err
}

// roleID adds the prefix that every role id has.
func roleID(role string) string {
	role = strings.TrimSpace(role)
	if role == "" || strings.HasPrefix(role, "role_") {
		return role
	}
	return "role_" + role
}

func strategy(s string) string {
	if strings.TrimSpace(s) == "cumulative" {
		return "cumulative"
	}
	return "first_match"
}

// groupGrant gives a role to a group of the identity provider. Without a vDC it
// is for the whole tenant.
type groupGrant struct {
	Group  string  `json:"group"`
	Tenant string  `json:"tenantId"`
	VDC    *string `json:"vdcId"`
	Role   string  `json:"role"`
}

// plain is a value as JavaScript's String shows it, without space around it.
func plain(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(v)
	case map[string]any:
		return "[object Object]"
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

// parseMapping reads a list of grants, or the older object from group to role,
// or the text of either. Rows without a group or a role are left out.
func parseMapping(v any) []groupGrant {
	if text, ok := v.(string); ok {
		v = nil
		if json.Unmarshal([]byte(text), &v) != nil {
			return []groupGrant{}
		}
	}
	out := []groupGrant{}
	add := func(group, tenant, vdc, role string) {
		if group == "" || role == "" || slices.Contains([]string{"__proto__", "constructor", "prototype"}, group) {
			return
		}
		g := groupGrant{Group: group, Tenant: cmp.Or(tenant, authz.DefaultTenant), Role: role}
		if vdc != "" {
			g.VDC = &vdc
		}
		out = append(out, g)
	}
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			if row, ok := item.(map[string]any); ok {
				either := func(key, other string) string {
					if row[key] != nil {
						return plain(row[key])
					}
					return plain(row[other])
				}
				add(plain(row["group"]), either("tenant", "tenantId"), either("vdc", "vdcId"), plain(row["role"]))
			}
		}
	case map[string]any:
		for group, role := range v {
			add(strings.TrimSpace(group), "", "", plain(role))
		}
	}
	return out
}

var domainLabel = regexp.MustCompile(`^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$`)

// parseDomains reads a list of e-mail domains, and leaves out what is none.
func parseDomains(v any) []string {
	out := []string{}
	items, _ := v.([]any)
	for _, item := range items {
		text, _ := item.(string)
		domain := strings.TrimLeft(strings.ToLower(strings.TrimSpace(text)), "@")
		labels := strings.Split(domain, ".")
		if len(domain) > 253 || len(labels) < 2 || slices.ContainsFunc(labels, func(l string) bool { return !domainLabel.MatchString(l) }) || slices.Contains(out, domain) {
			continue
		}
		out = append(out, domain)
	}
	return out
}

func readIdentity(c *api.Call) error {
	t, err := identityTenant(c)
	if err != nil {
		return err
	}
	i, configured, err := loadIdentity(c.Context(), c.DB, t.ID)
	if err != nil {
		return err
	}
	type slice struct {
		ID     string `json:"id"`
		Tenant string `json:"tenantId"`
		Name   string `json:"name"`
		Slug   string `json:"slug"`
	}
	rows, _ := c.DB.Query(c.Context(), `SELECT id, tenant_id, name, slug FROM vdcs WHERE tenant_id = $1 ORDER BY name`, t.ID)
	vdcs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[slice])
	if err != nil {
		return err
	}
	roles, err := tenantRoles(c.Context(), c.DB, t.ID, nil)
	if err != nil {
		return err
	}
	type row struct {
		Group  string `json:"group"`
		Tenant string `json:"tenant"`
		VDC    string `json:"vdc"`
		Role   string `json:"role"`
	}
	mapping := []row{}
	for _, g := range i.mapping {
		r := row{Group: g.Group, Tenant: g.Tenant, Role: g.Role}
		if g.VDC != nil {
			r.VDC = *g.VDC
		}
		mapping = append(mapping, r)
	}
	text, err := json.Marshal(mapping)
	if err != nil {
		return err
	}
	origin := strings.TrimRight(c.Getenv("NEXTAUTH_URL"), "/")
	if origin == "" {
		origin = "http://" + c.R.Host
	}
	return c.JSON(http.StatusOK, data{struct {
		identity
		ID          string       `json:"tenant_id"`
		Configured  bool         `json:"configured"`
		SelfService bool         `json:"self_service"`
		Mapping     string       `json:"group_role_mapping"`
		Tenants     []customer   `json:"tenants"`
		VDCs        []slice      `json:"vdcs"`
		Roles       []tenantRole `json:"roles"`
		Origin      string       `json:"app_origin"`
		Callback    string       `json:"callback_url"`
		Login       string       `json:"login_url"`
	}{i, t.ID, configured, true, string(text), []customer{t}, append([]slice{}, vdcs...), roles, origin, origin + "/api/auth/callback/oidc-" + t.ID, origin + "/login/" + url.PathEscape(t.Slug)}})
}

type tenantRole struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	System bool   `json:"is_system"`
}

// tenantRoles lists the roles an identity provider of the tenant may give. The
// tenant runs that provider, so it gives only what an administrator of the
// tenant could, and nothing that changes the identity of a network card. With
// ids, the list is of those roles only.
func tenantRoles(ctx context.Context, db authz.Querier, id string, ids []string) ([]tenantRole, error) {
	rows, _ := db.Query(ctx, `SELECT id, name, is_system, coalesce(audience, ''), is_system OR tenant_id IS NULL, coalesce(tenant_id = $1, false),
			publish_all OR EXISTS (SELECT 1 FROM rbac_role_publications WHERE role_id = r.id AND tenant_id = $1)
		FROM rbac_roles r WHERE id <> ALL ($2) AND ($3::text[] IS NULL OR id = ANY ($3))
			AND NOT EXISTS (SELECT 1 FROM rbac_role_permissions WHERE role_id = r.id AND permission_id IN ('vm.config.nic.mac', 'vm.config.nic.vlan'))
		ORDER BY name`, id, slices.Concat(providerRoles, protectedRoles), ids)
	out := []tenantRole{}
	var (
		r                      tenantRole
		audience               string
		global, own, published bool
	)
	_, err := pgx.ForEachRow(rows, []any{&r.ID, &r.Name, &r.System, &audience, &global, &own, &published}, func() error {
		if assignable(audience, id, global, own, published) {
			out = append(out, r)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list the roles of a tenant: %w", err)
	}
	return out, nil
}

func isWebAddress(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func saveIdentity(c *api.Call) error {
	t, err := identityTenant(c)
	if err != nil {
		return err
	}
	bad := func(message string) error { return api.Refuse(http.StatusBadRequest, message) }
	text, err := io.ReadAll(c.R.Body)
	if err != nil {
		return err
	}
	body, err := loose.Read(bytes.NewReader(text))
	if first := bytes.TrimSpace(text); err != nil || first[0] != '{' && first[0] != '[' {
		return bad("Invalid body")
	}
	get := func(key string) string { return strings.TrimSpace(body.String(key)) }
	i := newIdentity()
	i.Enabled = body["enabled"] == true
	i.Issuer, i.ClientID = get("issuer_url"), get("client_id")
	if i.Enabled && i.Issuer == "" {
		return bad("Issuer URL is required")
	}
	if i.Enabled && i.ClientID == "" {
		return bad("Client ID is required")
	}
	i.Authorization, i.Token, i.UserInfo = get("authorization_url"), get("token_url"), get("userinfo_url")
	addresses := slices.DeleteFunc([]string{i.Issuer, i.Authorization, i.Token, i.UserInfo}, func(s string) bool { return s == "" })
	if slices.ContainsFunc(addresses, func(a string) bool { return !isWebAddress(a) }) {
		return bad("Endpoints must be http or https URLs")
	}

	// The domains and the proxy are for the provider to choose. What the body
	// says about them is ignored.
	stored, _, err := loadIdentity(c.Context(), c.DB, t.ID)
	if err != nil {
		return err
	}
	direct := func(stored identity) error {
		for _, a := range addresses {
			if idp.Proxied(stored.proxy, stored.proxyExcepts, a, c.Getenv) {
				return bad(idp.ErrProxied.Error())
			}
		}
		return nil
	}
	if err := direct(stored); err != nil {
		return err
	}
	for _, a := range addresses {
		if err := idp.Check(c.Context(), a); err != nil {
			return bad(err.Error())
		}
	}
	errNoDomain := bad("Self-service requires at least one allowed e-mail domain")
	if len(stored.Domains) == 0 {
		return errNoDomain
	}

	i.Name, i.Scopes = cmp.Or(get("provider_name"), i.Name), cmp.Or(get("scopes"), i.Scopes)
	i.ClaimEmail, i.ClaimName, i.ClaimGroups = cmp.Or(get("claim_email"), i.ClaimEmail), cmp.Or(get("claim_name"), i.ClaimName), cmp.Or(get("claim_groups"), i.ClaimGroups)
	i.Provision = body["auto_provision"] != false
	i.DefaultRole = cmp.Or(roleID(plain(body["default_role"])), tenantViewer)
	i.Strategy = strategy(body.String("group_mapping_strategy"))
	if i.Enabled { // otherwise nobody could sign in
		i.LocalLogin, i.ForceSSO = body["show_local_login"] != false, body["force_sso_redirect"] == true
	}
	i.mapping = parseMapping(body["group_role_mapping"])
	if err := checkMapping(c, t.ID, i); err != nil {
		return err
	}
	required, isSet := body["require_group"].(bool)
	if required && len(i.mapping) == 0 {
		return bad("Requiring a mapped group needs at least one group mapping row")
	}

	var secret *string
	if s := get("client_secret"); s != "" {
		sealed, err := c.Keys.Encrypt(s)
		if err != nil {
			return err
		}
		secret = &sealed
	}
	details := map[string]any{
		"connection": t.ID, "enabled": i.Enabled, "issuer_url": orNil(i.Issuer), "client_id": orNil(i.ClientID), "clientSecretChanged": secret != nil, "self_service": true, "trusted_endpoints": false,
	}
	var group *bool
	if isSet {
		group, details["require_group"] = &required, required
	}
	err = c.Tx(func(tx pgx.Tx) error {
		// The provider may have changed its part since it was read above.
		stored, err := lockIdentity(c.Context(), tx, t.ID)
		if err != nil {
			return err
		}
		if err := direct(stored); err != nil {
			return err
		}
		if len(stored.Domains) == 0 {
			return errNoDomain
		}
		if secret == nil && stored.HasSecret && (idp.Moved(stored.Issuer, i.Issuer) || idp.Moved(stored.Token, i.Token)) {
			return bad(idp.SecretAgain)
		}
		_, err = tx.Exec(c.Context(), `INSERT INTO oidc_config AS o (id, tenant_id, enabled, provider_name, issuer_url, client_id, scopes, authorization_url, token_url, userinfo_url, claim_email, claim_name, claim_groups,
				auto_provision, default_role, show_local_login, force_sso_redirect, group_role_mapping, group_mapping_strategy, allowed_domains, trusted_endpoints, client_secret_enc, require_group, created_at, updated_at)
			VALUES ($1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, false, $20, coalesce($21, false), $22, $22)
			ON CONFLICT (id) DO UPDATE SET enabled = excluded.enabled, provider_name = excluded.provider_name, issuer_url = excluded.issuer_url, client_id = excluded.client_id, scopes = excluded.scopes,
				authorization_url = excluded.authorization_url, token_url = excluded.token_url, userinfo_url = excluded.userinfo_url, claim_email = excluded.claim_email, claim_name = excluded.claim_name, claim_groups = excluded.claim_groups,
				auto_provision = excluded.auto_provision, default_role = excluded.default_role, show_local_login = excluded.show_local_login, force_sso_redirect = excluded.force_sso_redirect,
				group_role_mapping = excluded.group_role_mapping, group_mapping_strategy = excluded.group_mapping_strategy, allowed_domains = excluded.allowed_domains, trusted_endpoints = false,
				client_secret_enc = coalesce($20, o.client_secret_enc), require_group = coalesce($21, o.require_group), updated_at = excluded.updated_at`,
			t.ID, i.Enabled, i.Name, i.Issuer, i.ClientID, i.Scopes, orNil(i.Authorization), orNil(i.Token), orNil(i.UserInfo), i.ClaimEmail, i.ClaimName, i.ClaimGroups,
			i.Provision, i.DefaultRole, i.LocalLogin, i.ForceSSO, i.mapping, i.Strategy, stored.Domains, secret, group, time.Now().UTC().Truncate(time.Millisecond))
		if err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: "update", Category: "settings", ResourceType: "oidc_config", ResourceID: t.ID, ResourceName: "OIDC connection of " + t.Name, Details: details})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]bool{"success": true})
}

func orNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// checkMapping keeps a mapping inside its tenant. Nobody hands out a role with
// permissions they do not hold: whoever runs the identity provider chooses who
// is in its groups.
func checkMapping(c *api.Call, id string, i identity) error {
	ctx, db := c.Context(), c.DB
	bad := func(message string) error { return api.Refuse(http.StatusBadRequest, message) }
	roles, vdcs := []string{i.DefaultRole}, []string{}
	for _, g := range i.mapping {
		if g.Tenant != id {
			return bad("Group mapping rows must target this tenant")
		}
		roles = append(roles, roleID(g.Role))
		if g.VDC != nil {
			vdcs = append(vdcs, *g.VDC)
		}
	}
	rows, err := db.Query(ctx, `SELECT id, pve_pool_name FROM vdcs WHERE id = ANY ($1) AND tenant_id = $2`, vdcs, id)
	if err != nil {
		return err
	}
	pools := map[string]string{}
	var vdc, pool string
	if _, err := pgx.ForEachRow(rows, []any{&vdc, &pool}, func() error { pools[vdc] = pool; return nil }); err != nil {
		return err
	}
	if slices.ContainsFunc(vdcs, func(v string) bool { _, ok := pools[v]; return !ok }) {
		return bad("Unknown vDC in group mapping")
	}
	allowed, err := tenantRoles(ctx, db, id, roles)
	if err != nil {
		return err
	}
	for n, role := range roles {
		if slices.ContainsFunc(allowed, func(r tenantRole) bool { return r.ID == role }) {
			continue
		}
		if n == 0 {
			return bad("The default role cannot be granted in this tenant")
		}
		return bad("A group mapping row uses a role that cannot be granted in this tenant")
	}
	for n, role := range roles {
		scope := authz.Scope{Type: authz.ScopeInherit}
		if n > 0 && i.mapping[n-1].VDC != nil {
			scope = authz.Scope{Type: authz.ScopePool, Target: pools[*i.mapping[n-1].VDC]}
		}
		if err := rbac.Holds(c, db, role, scope); err != nil {
			return err
		}
	}
	return nil
}

// testIdentity reads the discovery document of an issuer before it is saved.
func testIdentity(c *api.Call) error {
	t, err := identityTenant(c)
	if err != nil {
		return err
	}
	type answer struct {
		OK        bool           `json:"success"`
		Error     string         `json:"error,omitempty"`
		Endpoints map[string]any `json:"endpoints,omitempty"`
	}
	body, err := loose.ReadOr(c.R.Body)
	if err != nil && !errors.Is(err, loose.ErrNull) {
		return err
	}
	issuer := plain(body["issuer_url"])
	if err := idp.Check(c.Context(), issuer); err != nil {
		return &api.Refusal{Status: http.StatusBadRequest, Body: answer{Error: err.Error()}}
	}
	stored, _, err := loadIdentity(c.Context(), c.DB, t.ID)
	if err != nil {
		return err
	}
	if idp.Proxied(stored.proxy, stored.proxyExcepts, issuer, c.Getenv) {
		return c.JSON(http.StatusOK, answer{Error: idp.ErrProxied.Error()})
	}
	doc, err := idp.Discover(c.Context(), issuer)
	if err != nil {
		return c.JSON(http.StatusOK, answer{Error: err.Error()})
	}
	var missing []string
	for _, key := range []string{"authorization_endpoint", "token_endpoint", "issuer"} {
		if !loose.Truthy(doc[key]) {
			missing = append(missing, key)
		}
	}
	if missing != nil {
		return c.JSON(http.StatusOK, answer{Error: "Missing required fields: " + strings.Join(missing, ", ")})
	}
	found := map[string]any{"issuer": doc["issuer"], "authorization_endpoint": doc["authorization_endpoint"], "token_endpoint": doc["token_endpoint"], "userinfo_endpoint": nil}
	if loose.Truthy(doc["userinfo_endpoint"]) {
		found["userinfo_endpoint"] = doc["userinfo_endpoint"]
	}
	return c.JSON(http.StatusOK, answer{OK: true, Endpoints: found})
}
