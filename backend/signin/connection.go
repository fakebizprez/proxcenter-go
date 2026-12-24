package signin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// home is the provider's tenant, and the id of its connection.
const home = "default"

// connection is one identity provider: that of the provider, or that of one
// tenant, whose id it has.
type connection struct {
	ID, Name, Issuer, ClientID, Secret, Scopes      string
	AuthorizationURL, TokenURL, UserinfoURL         string
	ClaimEmail, ClaimName, ClaimGroups, DefaultRole string
	Enabled, Provision, ShowLocal, ForceSSO         bool
	NeedVerified, VouchesForAll, NeedGroup          bool
	Cumulative                                      bool // all matching rows count, not only the first
	Mapping                                         []grant
	Domains                                         []string
	Proxy                                           proxySettings
	// Strict means that the server only calls public https addresses. A tenant
	// runs this identity provider, and decides where its addresses point.
	Strict bool

	tenantEnabled bool
}

// provider is the id NextAuth has for a connection. It is in the callback
// address, which each identity provider knows.
func (c *connection) provider() string {
	if c.ID == home {
		return "oidc"
	}
	return "oidc-" + c.ID
}

func (c *connection) live() bool {
	return c.Enabled && c.Issuer != "" && c.ClientID != "" && c.tenantEnabled
}

const connectionSQL = `SELECT o.id, o.enabled, o.provider_name, o.issuer_url, o.client_id, o.client_secret_enc, o.scopes,
	coalesce(o.authorization_url, ''), coalesce(o.token_url, ''), coalesce(o.userinfo_url, ''), o.claim_email, o.claim_name, coalesce(o.claim_groups, ''),
	o.auto_provision, o.default_role, o.show_local_login, o.force_sso_redirect, o.require_verified_email, o.idp_verifies_email, o.require_group,
	o.group_role_mapping, o.group_mapping_strategy, o.trusted_endpoints, coalesce(o.proxy_url, ''), coalesce(o.proxy_username, ''), o.proxy_password_enc, coalesce(o.proxy_bypass, ''),
	o.allowed_domains, t.enabled, t.oidc_self_service
	FROM oidc_config o JOIN tenants t ON t.id = o.tenant_id `

func readConnections(ctx context.Context, c *api.Call, where string, args ...any) ([]*connection, error) {
	rows, err := c.DB.Query(ctx, connectionSQL+where, args...)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*connection, error) {
		var (
			o                      connection
			secret, password       *string
			mapping, domains       []byte
			strategy               string
			trusted, tenantManages bool
		)
		err := row.Scan(&o.ID, &o.Enabled, &o.Name, &o.Issuer, &o.ClientID, &secret, &o.Scopes, &o.AuthorizationURL, &o.TokenURL, &o.UserinfoURL,
			&o.ClaimEmail, &o.ClaimName, &o.ClaimGroups, &o.Provision, &o.DefaultRole, &o.ShowLocal, &o.ForceSSO, &o.NeedVerified, &o.VouchesForAll, &o.NeedGroup,
			&mapping, &strategy, &trusted, &o.Proxy.url, &o.Proxy.user, &password, &o.Proxy.bypass, &domains, &o.tenantEnabled, &tenantManages)
		if err != nil {
			return nil, err
		}
		o.Name, o.Scopes, o.DefaultRole = orElse(o.Name, "SSO"), orElse(o.Scopes, "openid profile email"), orElse(o.DefaultRole, "viewer")
		o.ClaimEmail, o.ClaimName, o.ClaimGroups = orElse(o.ClaimEmail, "email"), orElse(o.ClaimName, "name"), orElse(o.ClaimGroups, "groups")
		o.Mapping, o.Cumulative = readMapping(mapping), strategyOf(strategy) == cumulative
		o.Domains = domainsOf(decoded(domains))
		o.Strict = o.ID != home && (tenantManages || !trusted)
		o.Secret, o.Proxy.password = opened(c, secret, "client secret"), opened(c, password, "proxy password")
		return &o, nil
	})
	if err != nil {
		return nil, fmt.Errorf("read the single sign-on connections: %w", err)
	}
	return list, nil
}

func orElse(s, other string) string {
	if s == "" {
		return other
	}
	return s
}

// decoded reads a JSON column.
func decoded(raw []byte) any {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return nil
	}
	return v
}

// readConnection returns nil when a tenant has no connection.
func readConnection(ctx context.Context, c *api.Call, id string) (*connection, error) {
	found, err := readConnections(ctx, c, `WHERE o.id = $1`, id)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return found[0], nil
}

// connectionOf returns the id of the connection a user came through.
func connectionOf(ctx context.Context, c *api.Call, user string) (string, error) {
	var id *string
	err := c.DB.QueryRow(ctx, `SELECT oidc_connection_id FROM users WHERE id = $1`, user).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (id == nil || *id == "") {
		return home, nil
	}
	if err != nil {
		return "", err
	}
	return *id, nil
}

// opened is a stored secret. One that cannot be read is logged and empty, so
// that a sign-in fails and the settings still open.
func opened(c *api.Call, sealed *string, what string) string {
	if sealed == nil || *sealed == "" {
		return ""
	}
	clear, err := c.Keys.Decrypt(*sealed)
	if err != nil {
		c.Log.Error("cannot open a secret of single sign-on", "what", what, "error", err)
		return ""
	}
	return clear
}
