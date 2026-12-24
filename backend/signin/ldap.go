package signin

import (
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/idp"
)

const userFilter = "(uid={{username}})"

// roleRow is a row of the group mapping of a directory, which only knows the
// provider's tenant.
type roleRow struct {
	Group string `json:"group"`
	Role  string `json:"role"`
}

func roleRows(raw []byte) []roleRow {
	rows := []roleRow{}
	for _, g := range readMapping(raw) {
		rows = append(rows, roleRow{g.Group, g.Role})
	}
	return rows
}

func readLDAP(c *api.Call) error {
	if err := c.ProviderAdmin(manageSettings); err != nil {
		return err
	}
	type row struct {
		Enabled                            bool
		URL, BindDN, BaseDN, Filter, Email string
		Name                               string
		Insecure                           bool
		CA                                 string
		HasPassword                        bool
		GroupAttribute                     string
		Mapping                            []byte
		Role                               string
		NeedGroup                          bool
		Allowed                            []byte
	}
	list, err := collect[row](c.Context(), c, `SELECT enabled, url, coalesce(bind_dn, ''), base_dn, user_filter, email_attribute, name_attribute, tls_insecure, coalesce(ca_cert, ''),
		coalesce(bind_password_enc, '') <> '', coalesce(group_attribute, ''), group_role_mapping, coalesce(default_role, ''), require_group, allowed_groups FROM ldap_config WHERE id = 'default'`)
	if err != nil {
		return err
	}
	r := row{Filter: userFilter, Email: "mail", Name: "cn"}
	if len(list) > 0 {
		r = list[0]
	}
	allowed, ok := decoded(r.Allowed).([]any)
	if !ok {
		allowed = []any{}
	}
	answer := map[string]any{
		"enabled": r.Enabled, "url": r.URL, "bind_dn": r.BindDN, "base_dn": r.BaseDN, "user_filter": r.Filter, "email_attribute": r.Email, "name_attribute": r.Name,
		"tls_insecure": r.Insecure, "ca_cert": r.CA, "group_attribute": orElse(r.GroupAttribute, "memberOf"), "group_role_mapping": jsonText(roleRows(r.Mapping)),
		"default_role": orElse(r.Role, "role_viewer"), "require_group": r.NeedGroup, "allowed_groups": allowed,
	}
	if len(list) > 0 {
		answer["hasBindPassword"] = r.HasPassword
	}
	return c.JSON(http.StatusOK, map[string]any{"data": answer})
}

func saveLDAP(c *api.Call) error {
	if err := c.ProviderAdmin(manageSettings); err != nil {
		return err
	}
	f, err := readForm(c)
	if err != nil {
		return err
	}
	bad := func(message string) error { return api.Refuse(http.StatusBadRequest, message) }
	if f.on("enabled") && !f.on("url") {
		return bad("LDAP URL is required")
	}
	if f.on("enabled") && !f.on("base_dn") {
		return bad("Base DN is required")
	}
	ca := trimmed(f.values["ca_cert"])
	if ca != "" && !strings.Contains(ca, "-----BEGIN CERTIFICATE-----") {
		return bad("The CA certificate must be in PEM format (-----BEGIN CERTIFICATE-----)")
	}
	rows, start := roleRows(f.raw["group_role_mapping"]), f.text("default_role", "role_viewer")
	mapping := []grant{{Tenant: home, Role: start}}
	for _, r := range rows {
		mapping = append(mapping, grant{Tenant: home, Role: r.Role})
	}
	if p := protectedIn(rolesOf(mapping)...); p != nil {
		if err := superAdminOnly(c, "Only a super admin can set "+strings.Join(p, ", ")+" as the LDAP default role or a group mapping target"); err != nil {
			return err
		}
	}
	if err := checkMapping(c.Context(), c, mapping); err != nil {
		return err
	}
	allowed := []string{}
	if list, ok := f.values["allowed_groups"].([]any); ok {
		for _, g := range list {
			s := strings.TrimSpace(words(g))
			if g == nil {
				s = "null" // String(null), as Node saves it
			}
			if s != "" {
				allowed = append(allowed, s)
			}
		}
	}
	address, base, password := f.text("url", ""), f.text("base_dn", ""), f.text("bind_password", "")
	args := []any{
		now(), f.on("enabled"), address, pointer(f.text("bind_dn", "")), base, f.text("user_filter", userFilter), f.text("email_attribute", "mail"), f.text("name_attribute", "cn"),
		f.on("tls_insecure"), pointer(ca), f.text("group_attribute", "memberOf"), jsonText(rows), start, f.on("require_group"), jsonText(allowed),
	}
	if f.err != nil {
		return f.err
	}
	var sealed *string
	if password != "" {
		s, err := c.Keys.Encrypt(password)
		if err != nil {
			return err
		}
		sealed = &s
	}
	details := map[string]any{"url": pointer(address), "base_dn": pointer(base), "bindPasswordChanged": password != "", "caCert": ca != ""}
	if v, sent := f.values["enabled"]; sent {
		details["enabled"] = v
	}
	ctx := c.Context()
	err = c.Tx(func(tx pgx.Tx) error {
		if password == "" {
			var kept string
			err := tx.QueryRow(ctx, `SELECT url FROM ldap_config WHERE id = 'default' AND coalesce(bind_password_enc, '') <> '' FOR UPDATE`).Scan(&kept)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err == nil && idp.Moved(kept, address) {
				return bad("The LDAP address changed: enter the bind password again")
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO ldap_config AS l (id, created_at, updated_at, enabled, url, bind_dn, base_dn, user_filter, email_attribute, name_attribute, tls_insecure, ca_cert,
				group_attribute, group_role_mapping, default_role, require_group, allowed_groups, bind_password_enc)
			VALUES ('default', $1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::text::jsonb, $13, $14, $15::text::jsonb, $16)
			ON CONFLICT (id) DO UPDATE SET updated_at = excluded.updated_at, enabled = excluded.enabled, url = excluded.url, bind_dn = excluded.bind_dn, base_dn = excluded.base_dn,
				user_filter = excluded.user_filter, email_attribute = excluded.email_attribute, name_attribute = excluded.name_attribute, tls_insecure = excluded.tls_insecure, ca_cert = excluded.ca_cert,
				group_attribute = excluded.group_attribute, group_role_mapping = excluded.group_role_mapping, default_role = excluded.default_role, require_group = excluded.require_group,
				allowed_groups = excluded.allowed_groups, bind_password_enc = coalesce(excluded.bind_password_enc, l.bind_password_enc)`, append(args, sealed)...)
		if err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "update", Category: "settings", ResourceType: "ldap_config", ResourceID: home, ResourceName: "LDAP configuration", Details: details})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true})
}
