package apitoken

import (
	"cmp"
	"context"
	"errors"
	"iter"
	"net/http"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// Whoever offers the routes of the lists in another form, as backend/mcp does,
// checks the token at its own door with Identify, shows with Opens what the
// token can use, and sends each request to its route, which checks it again.

// Entry is a route of the lists. Its Path has names in the place of some parts,
// such as {id}.
type Entry struct {
	ID, Method, Path string
	Scopes           []string // any one opens it, and an empty list every token
	Guest            GuestParts
}

// GuestParts names the parts of the path where a route takes its guest: all in
// one Key, or each by itself. A Number that is no part of the path is a field of
// the body. It is empty for a route without a guest.
type GuestParts struct{ Key, Connection, Type, Node, Number string }

// Names are the names that are there.
func (g GuestParts) Names() []string {
	return slices.DeleteFunc([]string{g.Key, g.Connection, g.Type, g.Node, g.Number}, func(name string) bool { return name == "" })
}

func (e *entry) public() Entry {
	out := Entry{ID: e.id, Method: e.method, Path: e.pattern, Scopes: slices.Clone(e.scopes)}
	if g := e.guest; g != nil {
		out.Guest = GuestParts{Key: g.key, Connection: g.connection, Type: g.kind, Node: g.node, Number: cmp.Or(g.vmid, g.field.name)}
		if g.field.name != "" && strings.Contains(e.pattern, "/{node}") {
			out.Guest.Node = "node"
		}
	}
	return out
}

// EntryOf returns an entry by its id.
func EntryOf(id string) (Entry, bool) {
	for e := range eachEntry {
		if e.id == id {
			return e.public(), true
		}
	}
	return Entry{}, false
}

// AllEntries goes through the entries of both lists.
func AllEntries() iter.Seq[Entry] {
	return func(yield func(Entry) bool) {
		for e := range eachEntry {
			if !yield(e.public()) {
				return
			}
		}
	}
}

// Identify checks the token of a request to a door that is not in the lists. It
// counts the requests to each door apart, against the limit for reading. The
// error is a *Refusal, which is in the audit log then, unless something broke.
func (t *Tokens) Identify(r *http.Request, door string) (principal.Principal, error) {
	secret, ok := SecretOf(r)
	if !ok {
		none := invalid()
		none.Message = "Not authenticated"
		return principal.Principal{}, none
	}
	p, most, err := t.identify(r.Context(), secret)
	if err == nil {
		_, err = t.count(p, p.TokenID+":"+door, most.read)
	}
	if refused, ok := errors.AsType[*Refusal](err); ok {
		t.recordDenied(r, secret, refused)
	}
	if err != nil {
		return principal.Principal{}, err
	}
	t.saveUse(r, p)
	return p, nil
}

// Opens reports for each entry whether a token can use it at all. Which
// connections and guests it reaches is seen when a request names them. An
// unknown entry is a mistake in the program, so it panics.
func (t *Tokens) Opens(ctx context.Context, p principal.Principal, ids []string) (map[string]bool, error) {
	inVDC := false
	if p.Tenant != authz.DefaultTenant {
		var err error
		if inVDC, err = t.Tenants.InVDC(ctx, p.Tenant); err != nil {
			return nil, err
		}
	}
	byID := map[string]*entry{}
	for e := range eachEntry {
		byID[e.id] = e
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		e := byID[id]
		if e == nil {
			panic("apitoken: no entry " + id)
		}
		if !e.opensTo(p) || e.perimeter == everywhere && !p.Connections.All || e.cluster && inVDC {
			continue
		}
		scope, permission := t.lost(ctx, p, e)
		out[id] = scope == "" && permission == ""
	}
	return out, nil
}
