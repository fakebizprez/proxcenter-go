package client

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
)

// GroupRole gives everyone in a group a role. Tenant and VDC say where, and
// only single sign-on knows them.
type GroupRole struct {
	Group  string `json:"group"`
	Tenant string `json:"tenant,omitempty"`
	VDC    string `json:"vdc,omitempty"`
	Role   string `json:"role"`
}

// EveryTenant is the tenant of a row for each tenant its role is meant for.
const EveryTenant = "*"

// groupRoles is a mapping, which the server sends as JSON inside of a text.
type groupRoles []GroupRole

func (g *groupRoles) UnmarshalJSON(raw []byte) error {
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return err
	}
	return json.Unmarshal([]byte(text), (*[]GroupRole)(g))
}

// Directory is the LDAP directory whose users may sign in.
type Directory struct {
	On             bool     `json:"enabled"`
	Address        string   `json:"url"`
	Account        string   `json:"bind_dn"`
	Password       string   `json:"bind_password,omitempty"` // empty keeps the stored one
	HasPassword    bool     `json:"-"`
	Base           string   `json:"base_dn"`
	Filter         string   `json:"user_filter"`
	Email          string   `json:"email_attribute"`
	Name           string   `json:"name_attribute"`
	GroupAttribute string   `json:"group_attribute"`
	Unchecked      bool     `json:"tls_insecure"` // any certificate is good
	CA             string   `json:"ca_cert"`
	NeedGroup      bool     `json:"require_group"`
	Allowed        []string `json:"allowed_groups"`
	Role           string   `json:"default_role"`

	Mapping []GroupRole `json:"-"`
}

const ldapPath = "/api/v1/auth/ldap"

// Directory reads the settings of the LDAP directory.
func (c *Client) Directory(ctx context.Context) (Directory, error) {
	v, err := read[struct {
		Directory
		HasPassword bool       `json:"hasBindPassword"`
		Mapping     groupRoles `json:"group_role_mapping"`
	}](ctx, c, ldapPath)
	v.Directory.HasPassword, v.Directory.Mapping = v.HasPassword, v.Mapping
	return v.Directory, err
}

func (d Directory) body(user string) any {
	return struct {
		Directory
		Mapping []GroupRole `json:"group_role_mapping"`
		User    string      `json:"test_username,omitempty"`
	}{d, d.Mapping, user}
}

// SetDirectory saves the settings of the LDAP directory.
func (c *Client) SetDirectory(ctx context.Context, d Directory) error {
	_, err := Send[struct{}](ctx, c, http.MethodPut, ldapPath, d.body(""))
	return err
}

// Found is a user of the directory, and what these settings make of them.
type Found struct {
	DN      string   `json:"dn"`
	Email   string   `json:"email"`
	Name    string   `json:"name"`
	Groups  []string `json:"groups"`
	Allowed bool     `json:"allowed"`
	Role    string   `json:"role"`
}

// TryDirectory checks settings that need not be saved. With the name of a user
// it also looks for them, which needs no password of theirs.
func (c *Client) TryDirectory(ctx context.Context, d Directory, user string) (*Found, error) {
	a, err := Send[struct {
		OK    bool   `json:"success"`
		Error string `json:"error"`
		User  *Found `json:"user"`
	}](ctx, c, http.MethodPost, ldapPath+"/test", d.body(user))
	if err == nil && !a.OK {
		err = errors.New(a.Error)
	}
	return a.User, err
}

// Place is a tenant, or a virtual datacenter of one.
type Place struct{ Tenant, VDC, Name string }

// SSO is the identity provider whose users may sign in.
type SSO struct {
	On          bool        `json:"enabled"`
	Name        string      `json:"provider_name"`
	Issuer      string      `json:"issuer_url"`
	ClientID    string      `json:"client_id"`
	Secret      string      `json:"client_secret"` // empty keeps the stored one
	Scopes      string      `json:"scopes"`
	EmailClaim  string      `json:"claim_email"`
	GroupClaim  string      `json:"claim_groups"`
	Role        string      `json:"default_role"`
	Newcomers   bool        `json:"auto_provision"` // who has no account gets one
	Local       bool        `json:"show_local_login"`
	Force       bool        `json:"force_sso_redirect"`
	NeedChecked bool        `json:"require_verified_email"`
	AllChecked  bool        `json:"idp_verifies_email"` // the provider checks addresses but does not say so
	NeedGroup   bool        `json:"require_group"`
	Mapping     []GroupRole `json:"group_role_mapping"`
	Strategy    string      `json:"group_mapping_strategy"`

	HasSecret bool    `json:"-"`
	Back      string  `json:"-"` // the address to enter at the provider
	Places    []Place `json:"-"`

	settings map[string]any // as the server gave them, so that nothing gets lost
}

// AllRows makes every row of the mapping that fits count, not only the first.
const AllRows = "cumulative"

const oidcPath = "/api/v1/auth/oidc"

// SSO reads the settings of single sign-on.
func (c *Client) SSO(ctx context.Context) (out SSO, err error) {
	raw, err := read[json.RawMessage](ctx, c, oidcPath)
	if err != nil {
		return out, err
	}
	type plain SSO
	var v struct {
		plain
		Mapping groupRoles `json:"group_role_mapping"`
		Secret  bool       `json:"hasClientSecret"`
		Origin  string     `json:"app_origin"`
		Tenants []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"tenants"`
		VDCs []struct {
			ID     string `json:"id"`
			Tenant string `json:"tenant_id"`
			Name   string `json:"name"`
		} `json:"vdcs"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return out, err
	}
	out = SSO(v.plain)
	out.Mapping, out.HasSecret, out.Back = v.Mapping, v.Secret, v.Origin+"/api/auth/callback/oidc"
	for _, t := range v.Tenants {
		out.Places = append(out.Places, Place{Tenant: t.ID, Name: t.Name})
		for _, d := range v.VDCs {
			if d.Tenant == t.ID {
				out.Places = append(out.Places, Place{Tenant: t.ID, VDC: d.ID, Name: t.Name + ", " + d.Name})
			}
		}
	}
	return out, json.Unmarshal(raw, &out.settings)
}

func (v SSO) body() (map[string]any, error) {
	if v.settings == nil {
		return nil, errors.New("the settings of single sign-on were not read")
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	body := maps.Clone(v.settings)
	return body, json.Unmarshal(raw, &body)
}

// SetSSO saves the settings of single sign-on. v comes from SSO.
func (c *Client) SetSSO(ctx context.Context, v SSO) error {
	body, err := v.body()
	if err != nil {
		return err
	}
	_, err = Send[struct{}](ctx, c, http.MethodPut, oidcPath, body)
	return err
}

// TrySSO asks the identity provider how to sign in there. The settings need not
// be saved. It does not check the client ID and its secret, which only a real
// sign-in does.
func (c *Client) TrySSO(ctx context.Context, v SSO) error {
	body, err := v.body()
	if err != nil {
		return err
	}
	a, err := Send[struct {
		OK    bool   `json:"success"`
		Error string `json:"error"`
	}](ctx, c, http.MethodPost, oidcPath+"/test", body)
	if err == nil && !a.OK {
		err = errors.New(a.Error)
	}
	return err
}

// Trim takes the rows without a group out of a mapping.
func Trim(rows []GroupRole) []GroupRole {
	return slices.DeleteFunc(slices.Clone(rows), func(r GroupRole) bool { return r.Group == "" || r.Role == "" })
}
