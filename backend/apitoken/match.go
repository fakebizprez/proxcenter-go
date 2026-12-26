package apitoken

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// entry is one route a token can call.
type entry struct {
	id, method string
	pattern    string   // {name} stands for one segment
	scopes     []string // any one is enough, and an empty list admits every token

	// Where the request names its connection.
	connection      string // a segment
	vmKey           string // a segment "connection:type:node:vmid"
	connectionField field
	perimeter       int

	only, except map[string][]string // values a segment must or must not have
	slash        string              // the one segment that may hold an escaped slash

	guest            *guestSource // the guest a tenant with a virtual datacenter must own
	cluster          bool         // not for a tenant with a virtual datacenter
	otherConnections []field
	otherPermissions []string // checked by the handler on top of the scope
}

const (
	// byHandler: the handler limits the connections itself.
	byHandler = iota + 1
	// everywhere: only for a token that is not limited to some connections.
	everywhere
)

type field struct {
	in   int
	name string
}

const (
	inBody = iota + 1
	inQuery
)

// guestSource is where a request names its guest: in four segments, in one
// key, or by number in a field.
type guestSource struct {
	connection, node, kind, vmid string
	mayMove                      bool // the guest may have left the node in the path
	key                          string
	field                        field
}

func (e *entry) writes() bool { return e.method != http.MethodGet }

// opensTo reports whether a token has one of the scopes.
func (e *entry) opensTo(p principal.Principal) bool {
	return len(e.scopes) == 0 || slices.ContainsFunc(e.scopes, func(id string) bool { return slices.Contains(p.Scopes, id) })
}

// match returns the raw values of the named segments.
func (e *entry) match(path string) (map[string]string, bool) {
	pattern, segments := strings.Split(e.pattern, "/"), strings.Split(path, "/")
	if len(pattern) != len(segments) || segments[0] != "" {
		return nil, false
	}
	values := map[string]string{}
	for i, p := range pattern[1:] {
		value := segments[i+1]
		if isDots(value) || value == "" {
			return nil, false
		}
		name, named := strings.CutPrefix(p, "{")
		name = strings.TrimSuffix(name, "}")
		if hasEscapedSlash(value) && (!named || name != e.slash || !safePath(value)) {
			return nil, false
		}
		if !named {
			if p != value {
				return nil, false
			}
			continue
		}
		if only := e.only[name]; only != nil && !slices.Contains(only, value) {
			return nil, false
		}
		// An escaped spelling of a refused value is refused too.
		if except := e.except[name]; except != nil && (strings.Contains(value, "%") || slices.Contains(except, value)) {
			return nil, false
		}
		values[name] = value
	}
	return values, true
}

// isDots also catches the escaped spellings, which Node's URL parser has
// already resolved by the time its matcher runs.
func isDots(segment string) bool {
	s := strings.ReplaceAll(strings.ToLower(segment), "%2e", ".")
	return s == "." || s == ".."
}

func hasEscapedSlash(s string) bool {
	s = strings.ToLower(s)
	return strings.Contains(s, "%2f") || strings.Contains(s, "%5c")
}

func safePath(raw string) bool {
	s, ok := unescape(raw)
	return ok && !strings.Contains(s, `\`) && !slices.ContainsFunc(strings.Split(s, "/"), func(part string) bool {
		return part == "" || part == "." || part == ".."
	})
}

// unescape is decodeURIComponent.
func unescape(raw string) (string, bool) {
	s, err := url.PathUnescape(raw)
	return s, err == nil && utf8.ValidString(s)
}

// find returns the entry for a request. HEAD goes with GET.
func find(path, method string) (*entry, map[string]string) {
	if method == http.MethodHead {
		method = http.MethodGet
	}
	for e := range eachEntry {
		if e.method == method {
			if values, ok := e.match(path); ok {
				return e, values
			}
		}
	}
	return nil, nil
}

// allowed is the Allow header of a path, empty when tokens cannot use it.
func allowed(path string) string {
	var methods []string
	for e := range eachEntry {
		if !slices.Contains(methods, e.method) {
			if _, ok := e.match(path); ok {
				methods = append(methods, e.method)
			}
		}
	}
	if slices.Contains(methods, http.MethodGet) {
		methods = append(methods, http.MethodHead)
	}
	return strings.Join(methods, ", ")
}

// Entries returns the ids of the entries for one method of a path.
// The names of path parameters do not matter.
func Entries(method, path string) []string {
	var ids []string
	for e := range eachEntry {
		if e.method == method && unnamed(e.pattern) == unnamed(path) {
			ids = append(ids, e.id)
		}
	}
	return ids
}

func unnamed(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if strings.HasPrefix(part, "{") {
			parts[i] = "{}"
		}
	}
	return strings.Join(parts, "/")
}
