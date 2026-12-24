package signin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

func listTenantSSO(c *api.Call) error {
	if err := c.ProviderAdmin(manageSettings); err != nil {
		return err
	}
	type row struct {
		ID            string `json:"tenant_id"`
		Slug          string `json:"slug"`
		Name          string `json:"name"`
		TenantEnabled bool   `json:"tenant_enabled"`
		SelfService   bool   `json:"self_service"`
		Configured    bool   `json:"configured"`
		Enabled       bool   `json:"enabled"`
		Provider      string `json:"provider_name"`
		Issuer        string `json:"issuer_url"`
	}
	list, err := collect[row](c.Context(), c, `SELECT t.id, t.slug, t.name, t.enabled, t.oidc_self_service, o.id IS NOT NULL, coalesce(o.enabled, false), coalesce(o.provider_name, ''), coalesce(o.issuer_url, '')
		FROM tenants t LEFT JOIN oidc_config o ON o.tenant_id = t.id WHERE t.id <> 'default' ORDER BY t.name`)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": list})
}

type customer struct {
	ID, Slug, Name string
	SelfService    bool
}

// theCustomer checks the caller and returns the tenant the address names.
func theCustomer(c *api.Call, permission string) (t customer, err error) {
	if err := c.ProviderAdmin(permission); err != nil {
		return t, err
	}
	id := c.Param("tenantId")
	if id == home {
		return t, api.Refuse(http.StatusBadRequest, "The provider IdP is configured in OIDC / SSO > Provider")
	}
	err = c.DB.QueryRow(c.Context(), `SELECT id, slug, name, oidc_self_service FROM tenants WHERE id = $1`, id).Scan(&t.ID, &t.Slug, &t.Name, &t.SelfService)
	if errors.Is(err, pgx.ErrNoRows) {
		return t, api.Refuse(http.StatusNotFound, "Tenant not found")
	}
	return t, err
}

const tenantDefault = "role_tenant_viewer"

func readTenantSSO(c *api.Call) error {
	t, err := theCustomer(c, "admin.settings.view")
	if err != nil {
		return err
	}
	ctx := c.Context()
	r, found, err := readSSORow(ctx, c, t.ID)
	if err != nil {
		return err
	}
	answer := r.shown(c)
	origin := publicOrigin(c)
	answer["tenant_id"], answer["configured"], answer["self_service"], answer["trusted_endpoints"] = t.ID, found, t.SelfService, r.Trusted
	answer["default_role"] = orElse(roleID(r.DefaultRole), tenantDefault)
	answer["allowed_domains"] = domainsOf(decoded(r.Domains))
	answer["tenants"] = []tenantName{{t.ID, t.Name, t.Slug}}
	answer["callback_url"] = origin + "/api/auth/callback/oidc-" + t.ID
	answer["login_url"] = origin + "/login/" + escape(t.Slug)
	if answer["vdcs"], err = collect[vdcName](ctx, c, `SELECT id, tenant_id, name, slug FROM vdcs WHERE tenant_id = $1 ORDER BY name`, t.ID); err != nil {
		return err
	}
	roles, err := collect[role](ctx, c, roleSQL+`WHERE r.tenant_id IS NULL OR r.tenant_id = $1 OR r.audience = 'tenant' ORDER BY r.name`, t.ID)
	if err != nil {
		return err
	}
	type choice struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		System bool   `json:"is_system"`
	}
	choices := []choice{}
	for _, r := range roles {
		if r.grantableBy(t.ID) {
			choices = append(choices, choice{r.ID, r.Name, r.System})
		}
	}
	answer["roles"] = choices
	return c.JSON(http.StatusOK, map[string]any{"data": answer})
}

func (p *providers) saveTenantSSO(c *api.Call) error {
	t, err := theCustomer(c, "admin.settings.identity")
	if err != nil {
		return err
	}
	ctx := c.Context()
	bad := func(message string) error { return api.Refuse(http.StatusBadRequest, message) }
	f, err := readTenantForm(c)
	if err != nil {
		return err
	}
	if c.Caller.Kind == principal.Token && f.values["trusted_endpoints"] == true {
		return api.Refuse(http.StatusForbidden, "An API token cannot trust a tenant's endpoints")
	}
	text := func(name, other string) string { return orElse(trimmed(f.values[name]), other) }

	v := ssoValues{
		id: t.ID, enabled: f.values["enabled"] == true, name: text("provider_name", "SSO"), issuer: text("issuer_url", ""), clientID: text("client_id", ""),
		scopes: text("scopes", "openid profile email"), authorization: text("authorization_url", ""), token: text("token_url", ""), userinfo: text("userinfo_url", ""),
		claimEmail: text("claim_email", "email"), claimName: text("claim_name", "name"), claimGroups: text("claim_groups", "groups"),
		provision: f.values["auto_provision"] != false, role: orElse(roleID(words(f.values["default_role"])), tenantDefault),
		needGroup: f.choice("require_group"), mapping: readMapping(f.raw["group_role_mapping"]), strategy: strategyOf(f.values["group_mapping_strategy"]),
		domains: domainsOf(f.values["allowed_domains"]), secret: text("client_secret", ""), setProxy: true, proxyPassword: text("proxy_password", ""),
	}
	v.showLocal, v.force = !v.enabled || f.values["show_local_login"] != false, v.enabled && f.values["force_sso_redirect"] == true
	if v.enabled && v.issuer == "" {
		return bad("Issuer URL is required")
	}
	if v.enabled && v.clientID == "" {
		return bad("Client ID is required")
	}
	var addresses []string
	for _, a := range []string{v.issuer, v.authorization, v.token, v.userinfo} {
		if a == "" {
			continue
		}
		if _, ok := parseHTTP(a); !ok {
			return bad("Endpoints must be http or https URLs")
		}
		addresses = append(addresses, a)
	}

	// Handing the connection to the tenant ends the trust in its addresses, for
	// good: the provider has to trust them again.
	stored, _, err := readSSORow(ctx, c, t.ID)
	if err != nil {
		return err
	}
	selfService := deref(f.choice("self_service"), t.SelfService)
	trusted := !selfService && deref(f.choice("trusted_endpoints"), stored.Trusted)
	v.trusted = &trusted
	if v.proxy, err = f.proxy(); err != nil {
		return err
	}
	if v.proxy.user == "" {
		v.proxyPassword = ""
	}
	if !trusted {
		if err := p.reachable(ctx, v.proxy, addresses); err != nil {
			return err
		}
	}
	if selfService && len(v.domains) == 0 {
		return bad("Self-service requires at least one allowed e-mail domain")
	}
	if err := checkTenantMapping(ctx, c, t.ID, v.mapping, v.role); err != nil {
		return err
	}
	if deref(v.needGroup, false) && len(v.mapping) == 0 {
		return bad(needsMapping)
	}

	details := map[string]any{
		"connection": t.ID, "enabled": v.enabled, "issuer_url": pointer(v.issuer), "client_id": pointer(v.clientID), "clientSecretChanged": v.secret != "",
		"self_service": selfService, "trusted_endpoints": trusted, "proxy_url": pointer(v.proxy.url),
	}
	if v.needGroup != nil {
		details["require_group"] = *v.needGroup
	}
	err = c.Tx(func(tx pgx.Tx) error {
		if err := v.save(ctx, c, tx); err != nil {
			return err
		}
		if selfService != t.SelfService {
			if _, err := tx.Exec(ctx, `UPDATE tenants SET oidc_self_service = $2, updated_at = $3 WHERE id = $1`, t.ID, selfService, now()); err != nil {
				return err
			}
		}
		_, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "update", Category: "settings", ResourceType: "oidc_config", ResourceID: t.ID, ResourceName: "OIDC connection of " + t.Name, Details: details})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true})
}

// readTenantForm answers 400 to a body it cannot read.
func readTenantForm(c *api.Call) (*form, error) {
	var raw json.RawMessage
	if c.Decode(&raw) != nil {
		return nil, api.Refuse(http.StatusBadRequest, "Invalid body")
	}
	f := &form{}
	switch v := decoded(raw).(type) {
	case map[string]any:
		f.values = v
		return f, json.Unmarshal(raw, &f.raw)
	case []any: // for JavaScript, an object without any of the fields
		return f, nil
	}
	return nil, api.Refuse(http.StatusBadRequest, "Invalid body")
}

// reachable refuses addresses the server could not check at a sign-in: those
// that are not public, or are behind a proxy.
func (p *providers) reachable(ctx context.Context, s proxySettings, addresses []string) error {
	for _, a := range addresses {
		if u, _ := parseHTTP(a); proxyFor(s, u, p.getenv) != nil {
			return api.Refuse(http.StatusBadRequest, proxyInTheWay)
		}
	}
	for _, a := range addresses {
		if err := checkPublic(ctx, a); err != nil {
			return api.Refuse(http.StatusBadRequest, err.Error())
		}
	}
	return nil
}

// checkTenantMapping refuses rows and a default role that the identity provider
// of a tenant may not give. The messages name nothing outside the tenant.
func checkTenantMapping(ctx context.Context, c *api.Call, tenant string, mapping []grant, start string) error {
	bad := func(message string) error { return api.Refuse(http.StatusBadRequest, message) }
	roleIDs := []string{start}
	for _, g := range mapping {
		if g.Tenant != tenant {
			return bad("Group mapping rows must target this tenant")
		}
		roleIDs = append(roleIDs, roleID(g.Role))
	}
	vdcs, err := readVDCs(ctx, c, mapping)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(mapping, func(g grant) bool { return g.VDC != nil && vdcs[*g.VDC].Tenant != tenant }) {
		return bad("Unknown vDC in group mapping")
	}
	roles, err := readRoles(ctx, c, roleIDs)
	if err != nil {
		return err
	}
	if !roles[start].grantableBy(tenant) {
		return bad("The default role cannot be granted in this tenant")
	}
	if slices.ContainsFunc(roleIDs, func(id string) bool { return !roles[id].grantableBy(tenant) }) {
		return bad("A group mapping row uses a role that cannot be granted in this tenant")
	}
	return mustHold(c, append([]grant{{Tenant: tenant, Role: start}}, mapping...), vdcs)
}

func deleteTenantSSO(c *api.Call) error {
	t, err := theCustomer(c, "admin.settings.identity")
	if err != nil {
		return err
	}
	ctx := c.Context()
	err = c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM oidc_config WHERE id = $1`, t.ID); err != nil {
			return err
		}
		_, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "delete", Category: "settings", ResourceType: "oidc_config", ResourceID: t.ID, ResourceName: "OIDC connection of " + t.Name, Details: map[string]any{"connection": t.ID}})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true})
}
