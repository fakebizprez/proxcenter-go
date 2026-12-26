package signin

import "github.com/fakebizprez/proxcenter-go/backend/api"

// SignOn is an identity provider as a page shows it.
type SignOn struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address"` // where its sign-in starts
}

// WayIn says how somebody with one address gets into one tenant. The table in
// docs/invites.md has the cases.
type WayIn struct {
	Password bool    // somebody new may set a password
	Provider *SignOn // the identity provider that knows the address, or nil

	connection *connection // of the tenant, or nil
}

// WayInto returns the way into a tenant for an address.
//
// The identity provider of a tenant is never linked to an account by its
// address. So an account with an address of its domains would lock that person
// out of it, and nobody gets one that way. The provider's own links accounts, so
// there it matters only whether local sign-in is shown.
func WayInto(c *api.Call, tenant, email string) (WayIn, error) {
	o, err := readConnection(c.Context(), c, tenant)
	if err != nil {
		return WayIn{}, err
	}
	if o == nil || !o.live() {
		return WayIn{Password: true}, nil
	}
	w := WayIn{connection: o}
	knows := o.ID == home || o.allowsDomain(email)
	if knows {
		w.Provider = &SignOn{o.provider(), o.Name, PublicAddress(c.Kit) + "/portal/sign-in/with/" + escape(o.provider())}
	}
	w.Password = o.ShowLocal && (o.ID == home || !knows)
	return w, nil
}

// Nobody reports whether nobody with the address gets in.
func (w WayIn) Nobody() bool { return !w.Password && w.Provider == nil }

// Closed reports whether nobody new gets in, because only the identity provider
// could make the account and it makes none.
func (w WayIn) Closed() bool { return !w.Password && w.Provider != nil && !w.connection.Provision }

// Admits reports whether an account may join that signs in this way: via is the
// auth_provider of the user, and connection the oidc_connection_id. While local
// sign-in is hidden, only one of this identity provider may.
func (w WayIn) Admits(via, connection string) bool {
	if w.Nobody() {
		return false
	}
	return w.connection == nil || w.connection.ShowLocal || via == "oidc" && orElse(connection, home) == w.connection.ID
}
