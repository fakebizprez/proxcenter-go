package signin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/idp"
)

const manageSettings = "admin.settings"

type tenantName struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

type vdcName struct {
	ID     string `json:"id"`
	Tenant string `json:"tenantId"`
	Name   string `json:"name"`
	Slug   string `json:"slug"`
}

func collect[T any](ctx context.Context, c *api.Call, sql string, args ...any) ([]T, error) {
	rows, err := c.DB.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[T])
}

// ssoRow is a stored connection as the settings pages show it. A secret is only
// ever shown as being there.
type ssoRow struct {
	Enabled                                            bool
	Name, Issuer, ClientID, Scopes                     string
	AuthorizationURL, TokenURL, UserinfoURL            string
	ClaimEmail, ClaimName, ClaimGroups, DefaultRole    string
	Provision, ShowLocal, Force, NeedVerified, Vouches bool
	NeedGroup, Trusted, HasSecret, HasProxyPassword    bool
	Mapping, Domains                                   []byte
	Strategy, ProxyURL, ProxyUser, ProxyBypass         string
}

func readSSORow(ctx context.Context, c *api.Call, id string) (r ssoRow, found bool, err error) {
	list, err := collect[ssoRow](ctx, c, `SELECT enabled, provider_name, issuer_url, client_id, scopes, coalesce(authorization_url, ''), coalesce(token_url, ''), coalesce(userinfo_url, ''),
		claim_email, claim_name, coalesce(claim_groups, ''), default_role, auto_provision, show_local_login, force_sso_redirect, require_verified_email, idp_verifies_email,
		require_group, trusted_endpoints, coalesce(client_secret_enc, '') <> '', coalesce(proxy_password_enc, '') <> '', group_role_mapping, allowed_domains,
		group_mapping_strategy, coalesce(proxy_url, ''), coalesce(proxy_username, ''), coalesce(proxy_bypass, '') FROM oidc_config WHERE id = $1`, id)
	if err != nil {
		return r, false, err
	}
	if len(list) == 0 {
		return ssoRow{Provision: true, ShowLocal: true, NeedVerified: true}, false, nil
	}
	return list[0], true, nil
}

// shown is what both settings pages have in common.
func (r ssoRow) shown(c *api.Call) map[string]any {
	return map[string]any{
		"enabled": r.Enabled, "provider_name": orElse(r.Name, "SSO"), "issuer_url": r.Issuer, "client_id": r.ClientID, "scopes": orElse(r.Scopes, "openid profile email"),
		"authorization_url": r.AuthorizationURL, "token_url": r.TokenURL, "userinfo_url": r.UserinfoURL,
		"claim_email": orElse(r.ClaimEmail, "email"), "claim_name": orElse(r.ClaimName, "name"), "claim_groups": orElse(r.ClaimGroups, "groups"),
		"auto_provision": r.Provision, "show_local_login": r.ShowLocal, "force_sso_redirect": r.Force, "require_group": r.NeedGroup,
		"group_role_mapping": wire(readMapping(r.Mapping)), "group_mapping_strategy": strategyOf(r.Strategy), "hasClientSecret": r.HasSecret,
		"proxy_url": r.ProxyURL, "proxy_username": r.ProxyUser, "proxy_bypass": r.ProxyBypass, "hasProxyPassword": r.HasProxyPassword,
		"env_proxy": environmentProxy(c.Getenv), "app_origin": publicOrigin(c),
	}
}

func readSSO(c *api.Call) error {
	if err := c.ProviderAdmin(manageSettings); err != nil {
		return err
	}
	ctx := c.Context()
	r, _, err := readSSORow(ctx, c, home)
	if err != nil {
		return err
	}
	answer := r.shown(c)
	answer["default_role"], answer["require_verified_email"], answer["idp_verifies_email"] = orElse(r.DefaultRole, "viewer"), r.NeedVerified, r.Vouches
	if answer["tenants"], err = collect[tenantName](ctx, c, `SELECT id, name, slug FROM tenants ORDER BY name`); err != nil {
		return err
	}
	if answer["vdcs"], err = collect[vdcName](ctx, c, `SELECT id, tenant_id, name, slug FROM vdcs ORDER BY name`); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": answer})
}

const needsMapping = "Requiring a mapped group needs at least one group mapping row"

// superAdminOnly refuses a caller who is not a super admin.
func superAdminOnly(c *api.Call, message string) error {
	g, err := c.Grants()
	if err != nil {
		return err
	}
	if !g.IsSuperAdmin() {
		return api.Refuse(http.StatusForbidden, message)
	}
	return nil
}

// mayChooseProvider refuses who may not say where the provider's own users sign
// in. Whoever controls that place can sign in as any of them, so it takes a
// super admin. Node lets everyone with admin.settings do it.
func mayChooseProvider(c *api.Call) error {
	if err := c.ProviderAdmin(manageSettings); err != nil {
		return err
	}
	return superAdminOnly(c, "Only a super admin can change how users of the provider sign in")
}

func saveSSO(c *api.Call) error {
	if err := mayChooseProvider(c); err != nil {
		return err
	}
	ctx := c.Context()
	f, err := readForm(c)
	if err != nil {
		return err
	}
	enabled := f.on("enabled")
	if enabled && !f.on("issuer_url") {
		return api.Refuse(http.StatusBadRequest, "Issuer URL is required")
	}
	if enabled && !f.on("client_id") {
		return api.Refuse(http.StatusBadRequest, "Client ID is required")
	}
	mapping := readMapping(f.raw["group_role_mapping"])
	needGroup := f.choice("require_group")
	if deref(needGroup, false) && len(mapping) == 0 {
		return api.Refuse(http.StatusBadRequest, needsMapping)
	}
	start := f.text("default_role", "viewer")
	if err := checkMapping(ctx, c, append([]grant{{Tenant: home, Role: start}}, mapping...)); err != nil {
		return err
	}
	proxy, err := f.proxy()
	if err != nil {
		return err
	}
	secret, proxyPassword := f.text("client_secret", ""), ""
	if f.on("proxy_password") && proxy.user != "" {
		proxyPassword = words(f.values["proxy_password"])
	}
	row := ssoValues{
		id: home, enabled: enabled, name: f.text("provider_name", "SSO"), issuer: f.text("issuer_url", ""), clientID: f.text("client_id", ""), scopes: f.text("scopes", "openid profile email"),
		authorization: f.text("authorization_url", ""), token: f.text("token_url", ""), userinfo: f.text("userinfo_url", ""),
		claimEmail: f.text("claim_email", "email"), claimName: f.text("claim_name", "name"), claimGroups: f.text("claim_groups", "groups"),
		provision: f.on("auto_provision"), role: start,
		// The form for passwords can only be hidden while single sign-on is on.
		showLocal: !enabled || f.values["show_local_login"] != false, force: enabled && f.on("force_sso_redirect"),
		needVerified: f.choice("require_verified_email"), vouches: f.choice("idp_verifies_email"), needGroup: needGroup,
		mapping: mapping, strategy: strategyOf(f.values["group_mapping_strategy"]), secret: secret, setProxy: true, proxy: proxy, proxyPassword: proxyPassword,
	}
	if f.err != nil {
		return f.err
	}
	details := map[string]any{
		"issuer_url": pointer(row.issuer), "client_id": pointer(row.clientID), "clientSecretChanged": secret != "",
		"proxy_url": pointer(proxy.url), "proxyPasswordChanged": proxyPassword != "",
	}
	if v, sent := f.values["enabled"]; sent {
		details["enabled"] = v
	}
	if needGroup != nil {
		details["require_group"] = *needGroup
	}
	err = c.Tx(func(tx pgx.Tx) error {
		if err := row.save(ctx, c, tx); err != nil {
			return err
		}
		_, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "update", Category: "settings", ResourceType: "oidc_config", ResourceID: home, ResourceName: "OIDC/SSO configuration", Details: details})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true})
}

// checkMapping refuses rows that name a tenant or datacenter that is not there,
// a role that cannot be held in the tenant, or one with more than the caller
// holds. The default role is a row like the others.
func checkMapping(ctx context.Context, c *api.Call, mapping []grant) error {
	bad := func(format string, args ...any) error {
		return api.Refuse(http.StatusBadRequest, fmt.Sprintf(format, args...))
	}
	var ids []string
	for _, g := range mapping {
		if g.Tenant == everyTenant && g.VDC != nil {
			return bad("A mapping to every published tenant cannot name a vDC")
		}
		if g.Tenant != everyTenant {
			ids = append(ids, g.Tenant)
		}
	}
	rows, err := c.DB.Query(ctx, `SELECT id FROM tenants WHERE id = ANY($1)`, ids)
	if err != nil {
		return err
	}
	known, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if !slices.Contains(known, id) {
			return bad("Unknown tenant in group mapping: %s", id)
		}
	}
	vdcs, err := readVDCs(ctx, c, mapping)
	if err != nil {
		return err
	}
	for _, g := range mapping {
		if g.VDC == nil {
			continue
		}
		v, ok := vdcs[*g.VDC]
		if !ok {
			return bad("Unknown vDC in group mapping: %s", *g.VDC)
		}
		if v.Tenant != g.Tenant {
			return bad("vDC %s belongs to tenant %s, not %s", *g.VDC, v.Tenant, g.Tenant)
		}
	}

	var roleIDs []string
	for _, g := range mapping {
		roleIDs = append(roleIDs, roleID(g.Role))
	}
	roles, err := readRoles(ctx, c, roleIDs)
	if err != nil {
		return err
	}
	for _, id := range roleIDs {
		if r := roles[id]; r.Network {
			if err := superAdminOnly(c, "Only a super admin can map "+r.Name+": it grants NIC identity permissions"); err != nil {
				return err
			}
			break
		}
	}
	for i, g := range mapping {
		r, ok := roles[roleIDs[i]]
		switch {
		case !ok:
		case g.Tenant == everyTenant:
			if r.Audience == nil || *r.Audience != "service_desk" && *r.Audience != "tenant" {
				return bad("%s is not published to tenants, it cannot target every published tenant", r.Name)
			}
		case g.Tenant != home && slices.Contains(providerRoles, r.ID):
			return bad("%s can only be mapped in the provider tenant", r.Name)
		case !r.availableIn(g.Tenant):
			return bad("%s is not published to tenant %s", r.Name, g.Tenant)
		}
	}
	held := slices.Clone(mapping)
	for i, g := range held {
		if _, ok := roles[roleIDs[i]]; !ok { // what a sign-in gives instead
			held[i].Role = "role_viewer"
			if g.Tenant != home {
				held[i].Role = "role_tenant_viewer"
			}
		}
	}
	return mustHold(c, held, vdcs)
}

// ssoValues is a connection to save. A nil choice keeps what is stored, and so
// does an empty secret.
type ssoValues struct {
	id                               string
	enabled                          bool
	name, issuer, clientID, scopes   string
	authorization, token, userinfo   string
	claimEmail, claimName            string
	claimGroups, role, strategy      string
	provision, showLocal, force      bool
	needVerified, vouches, needGroup *bool
	trusted                          *bool
	mapping                          []grant
	domains                          []string // nil keeps them
	secret                           string
	setProxy                         bool
	proxy                            proxySettings
	proxyPassword                    string
}

func (v ssoValues) save(ctx context.Context, c *api.Call, tx pgx.Tx) error {
	seal := func(clear string) (*string, error) {
		if clear == "" {
			return nil, nil
		}
		sealed, err := c.Keys.Encrypt(clear)
		return &sealed, err
	}
	secret, err1 := seal(v.secret)
	password, err2 := seal(v.proxyPassword)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	at := now()
	if _, err := tx.Exec(ctx, `INSERT INTO oidc_config (id, tenant_id, created_at, updated_at) VALUES ($1, $1, $2, $2) ON CONFLICT (id) DO NOTHING`, v.id, at); err != nil {
		return err
	}
	if err := v.secretsStay(ctx, tx); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE oidc_config SET enabled = $2, provider_name = $3, issuer_url = $4, client_id = $5, scopes = $6,
			authorization_url = $7, token_url = $8, userinfo_url = $9, claim_email = $10, claim_name = $11, claim_groups = $12, auto_provision = $13, default_role = $14,
			show_local_login = $15, force_sso_redirect = $16, require_verified_email = coalesce($17, require_verified_email), idp_verifies_email = coalesce($18, idp_verifies_email),
			require_group = coalesce($19, require_group), group_role_mapping = $20::text::jsonb, group_mapping_strategy = $21, trusted_endpoints = coalesce($22, trusted_endpoints),
			allowed_domains = coalesce($23::text::jsonb, allowed_domains), client_secret_enc = coalesce($24, client_secret_enc), updated_at = $25 WHERE id = $1`,
		v.id, v.enabled, v.name, v.issuer, v.clientID, v.scopes, pointer(v.authorization), pointer(v.token), pointer(v.userinfo), v.claimEmail, v.claimName, v.claimGroups,
		v.provision, v.role, v.showLocal, v.force, v.needVerified, v.vouches, v.needGroup, jsonText(v.mapping), v.strategy, v.trusted, jsonOrNil(v.domains), secret, at)
	if err != nil || !v.setProxy {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE oidc_config SET proxy_url = $2, proxy_username = $3, proxy_bypass = $4,
		proxy_password_enc = CASE WHEN $3::text IS NULL THEN NULL ELSE coalesce($5, proxy_password_enc) END WHERE id = $1`,
		v.id, pointer(v.proxy.url), pointer(v.proxy.user), pointer(v.proxy.bypass), password)
	return err
}

// secretsStay refuses to keep a stored secret for another address: whoever may
// save these settings could have it sent to a server of their own.
func (v ssoValues) secretsStay(ctx context.Context, tx pgx.Tx) error {
	var (
		issuer, token, proxy   string
		hasSecret, hasPassword bool
	)
	err := tx.QueryRow(ctx, `SELECT issuer_url, coalesce(token_url, ''), coalesce(proxy_url, ''), coalesce(client_secret_enc, '') <> '', coalesce(proxy_password_enc, '') <> ''
		FROM oidc_config WHERE id = $1 FOR UPDATE`, v.id).Scan(&issuer, &token, &proxy, &hasSecret, &hasPassword)
	if err != nil {
		return err
	}
	if hasSecret && v.secret == "" && (idp.Moved(issuer, v.issuer) || idp.Moved(token, v.token)) {
		return api.Refuse(http.StatusBadRequest, idp.SecretAgain)
	}
	if v.setProxy && hasPassword && v.proxyPassword == "" && v.proxy.user != "" && idp.Moved(proxy, v.proxy.url) {
		return api.Refuse(http.StatusBadRequest, "The proxy address changed: enter the proxy password again")
	}
	return nil
}

func jsonOrNil(list []string) *string {
	if list == nil {
		return nil
	}
	s := jsonText(list)
	return &s
}

// testSSO reads the discovery document of an identity provider that is not
// saved yet.
func (p *providers) testSSO(c *api.Call) error {
	if err := c.ProviderAdmin(manageSettings); err != nil {
		return err
	}
	var route *proxyRoute
	log := func(status, message string, details map[string]any) error {
		details["proxy"] = nil
		if route != nil {
			details["proxy"] = route.shown
		}
		_, err := c.Audit.Record(c.Context(), audit.Entry{Action: "test", Category: "settings", ResourceType: "oidc_config", ResourceID: home, ResourceName: "OIDC/SSO configuration", Status: status, Error: message, Details: details})
		return err
	}
	wrong := func(message string) error {
		return c.JSON(http.StatusBadRequest, map[string]any{"success": false, "error": message})
	}
	broken := func(message string) error {
		if err := log(audit.Failure, message, map[string]any{"error": message}); err != nil {
			return err
		}
		return c.JSON(http.StatusInternalServerError, map[string]any{"success": false, "error": message})
	}

	f, err := readForm(c)
	if err != nil {
		return broken("The request body is not valid JSON")
	}
	if !f.on("issuer_url") {
		return wrong("Issuer URL is required")
	}
	target, err := url.Parse(discoveryAddress(words(f.values["issuer_url"])))
	if err != nil || target.Scheme == "" {
		return broken("The issuer URL is not valid")
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return wrong("Only http and https protocols are allowed")
	}
	target.User, target.RawQuery, target.Fragment = nil, "", ""
	settings, err := f.proxy()
	if err != nil {
		var no *api.Refusal
		if errors.As(err, &no) {
			_, problem := checkProxy(trimmed(f.values["proxy_url"]))
			return wrong(problem)
		}
		return err
	}
	if settings.user != "" {
		if f.on("proxy_password") {
			settings.password = words(f.values["proxy_password"])
		} else if saved, err := readConnection(c.Context(), c, home); err != nil {
			return err
		} else if saved != nil && saved.Proxy.user == settings.user && saved.Proxy.url == settings.url {
			// Only for the proxy it was saved with, or a form could send the
			// password to a proxy of its choice.
			settings.password = saved.Proxy.password
		}
	}
	route = proxyFor(settings, target, p.getenv)
	answer := map[string]any{"success": false, "via": "direct"}
	if route != nil {
		answer["via"], answer["proxy"], answer["proxy_source"] = "proxy", route.shown, route.source
	}
	fail := func(err error) error {
		why := describe(err, target, route)
		if err := log(audit.Failure, why.message, map[string]any{"error": why.message}); err != nil {
			return err
		}
		answer["error"], answer["error_code"], answer["error_host"], answer["error_status"] = why.message, why.code, why.host, why.status
		return c.JSON(http.StatusInternalServerError, answer)
	}

	r, err := http.NewRequest(http.MethodGet, target.String(), nil)
	if err != nil {
		return broken("The issuer URL is not valid")
	}
	r.Header.Set("Accept", "application/json")
	status, body, err := call(c.Context(), r, settings, false, true, p.getenv)
	if err != nil {
		return fail(err)
	}
	if status < 200 || status > 299 {
		answer["error"] = fmt.Sprintf("Discovery endpoint returned HTTP %d", status)
		return c.JSON(http.StatusOK, answer)
	}
	doc, ok := decoded(body).(map[string]any)
	if !ok {
		return fail(errors.New("the discovery document is not JSON"))
	}
	endpoints := map[string]any{}
	for _, name := range []string{"issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint"} {
		endpoints[name] = nil
		if truthy(doc[name]) {
			endpoints[name] = doc[name]
		}
	}
	answer["endpoints"] = endpoints
	var missing []string
	for _, name := range []string{"authorization_endpoint", "token_endpoint", "issuer"} {
		if endpoints[name] == nil {
			missing = append(missing, name)
		}
	}
	if missing != nil {
		answer["error"] = "Missing required fields: " + strings.Join(missing, ", ")
		return c.JSON(http.StatusOK, answer)
	}
	if err := log(audit.Success, "", map[string]any{"issuer_url": f.values["issuer_url"], "discoveredIssuer": doc["issuer"], "via": answer["via"], "success": true}); err != nil {
		return err
	}
	endpoints["jwks_uri"] = nil
	if truthy(doc["jwks_uri"]) {
		endpoints["jwks_uri"] = doc["jwks_uri"]
	}
	answer["success"], answer["message"] = true, "Discovery successful for "+words(doc["issuer"])
	return c.JSON(http.StatusOK, answer)
}
