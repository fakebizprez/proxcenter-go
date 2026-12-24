// Package principal says who is making a request: a signed-in user or an API
// token. Ported from legacy/frontend/src/lib/auth/principal.ts.
package principal

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// Kind is how the caller proved who they are.
type Kind string

// Kinds of principal.
const (
	Session Kind = "session"
	Token   Kind = "token"
)

// Principal is the caller of a request, working in one tenant.
type Principal struct {
	Kind   Kind
	Tenant string

	// For a session. A token never has a user of its own.
	UserID, Email, SessionID string

	// For a token.
	TokenID string
	// CreatorID is the user whose rights bound the token: its service account,
	// or else the user who made it. Empty once that user is deleted.
	CreatorID        string
	ServiceAccountID string   // empty when the token acts for a person
	Scopes           []string // as granted
	Permissions      []string // what the scopes stand for

	// Connections is where the caller may go. A session states All, because
	// its grants decide.
	Connections Connections
}

// Holds reports whether a token's scopes include permission. It says nothing
// about where: a list must still be narrowed to the token's connections. It is
// false for a session, whose grants are in authz.
func (p Principal) Holds(permission string) bool {
	if p.Kind != Token {
		return false
	}
	var g authz.Grants
	g.Add(authz.Scope{Type: authz.ScopeGlobal}, p.Permissions...)
	return g.CanGlobally(permission)
}

// Connections limits a token to some connections. The zero value allows none,
// so forgetting to set it never opens anything.
type Connections struct {
	All bool
	IDs []string // when not All
}

// Has reports whether the connection is allowed.
func (c Connections) Has(id string) bool { return c.All || slices.Contains(c.IDs, id) }

// MarshalJSON writes null for every connection, as the API and the database do.
func (c Connections) MarshalJSON() ([]byte, error) {
	if c.All {
		return []byte("null"), nil
	}
	return json.Marshal(append([]string{}, c.IDs...))
}

type key struct{}

// With returns a context that carries the caller.
func With(ctx context.Context, p Principal) context.Context { return context.WithValue(ctx, key{}, p) }

// From returns the caller, and false when nobody is identified.
func From(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(key{}).(Principal)
	return p, ok
}
