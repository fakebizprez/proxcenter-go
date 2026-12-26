package apitoken

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	notInScope    = "Connection not in token scope"
	clusterObject = "Cluster-level object not available to a vDC tenant token"
	guestOutside  = "Guest outside your vDC scope"
	guestUnknown  = "Unable to verify guest vDC scope"
	creatorLost   = "Token creator no longer holds this right"
	unverifiable  = "Unable to verify token scope"
	fleetOnly     = "This operation reaches every connection: it needs a token not restricted to connections"
)

// Allowed reports whether a request carries a token on a path tokens can use.
// A browser cannot send one from another site, so such a write needs no check
// of its origin.
func Allowed(r *http.Request) bool {
	_, ok := SecretOf(r)
	return ok && allowed(r.URL.EscapedPath()) != ""
}

type methodRefused struct {
	Error  string `json:"error"`
	Method string `json:"method"`
}

// Methods answers what needs no token check: OPTIONS on a path tokens can use,
// and a token with a method the path does not have. The rest goes on to next.
func Methods(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()
		_, token := SecretOf(r)
		if r.Method == http.MethodOptions || token {
			if allow := allowed(path); allow != "" {
				message := ""
				if r.Method == http.MethodOptions {
					message = "Preflight not supported: API tokens are server to server"
				} else if e, _ := find(path, r.Method); e == nil {
					message = "Method not allowed for this API token route"
				}
				if message != "" {
					w.Header().Set("Allow", allow)
					web.JSON(w, http.StatusMethodNotAllowed, methodRefused{message, r.Method})
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Guard serves one entry of the lists. A request with a token is checked,
// counted and, for a write, recorded, and then goes to next with its
// principal in the context. Any other request goes to session as it came. An
// unknown entry is a mistake in the program, so it panics.
func (t *Tokens) Guard(entryID string, next, session http.Handler) http.Handler {
	for e := range eachEntry {
		if e.id == entryID {
			t.served[entryID] = true
			return t.guard(e, next, session)
		}
	}
	panic("apitoken: no entry " + entryID)
}

// Unserved lists our own entries that no route has taken with Guard. Ask once
// all routes are there: one that is left over is a mistake in the program. The
// list of Node has routes that were dropped, and stays as it is.
func (t *Tokens) Unserved() (left []string) {
	for _, e := range ownEntries {
		if !t.served[e.id] {
			left = append(left, e.id)
		}
	}
	return left
}

func (t *Tokens) guard(e *entry, next, session http.Handler) http.Handler {
	return Methods(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secret, ok := SecretOf(r)
		if !ok {
			session.ServeHTTP(w, r)
			return
		}
		// The scopes are checked for this entry only, so the request must be
		// one of its own.
		method := r.Method
		if method == http.MethodHead {
			method = http.MethodGet
		}
		values, ok := e.match(r.URL.EscapedPath())
		if !ok || method != e.method {
			web.Fail(w, http.StatusUnauthorized, "Not authenticated")
			return
		}
		p, used, err := t.authenticate(r, secret, e)
		if err == nil {
			w.Header().Set("ProxCenter-Version", t.Version)
			err = t.inScope(r, p, e, values)
		}
		if err != nil {
			var refused *Refusal
			if !errors.As(err, &refused) {
				web.ServerError(w, r, t.Log, err)
				return
			}
			t.recordDenied(r, secret, refused)
			refused.Write(w)
			return
		}
		for name, n := range map[string]int{"RateLimit-Limit": used.limit, "RateLimit-Remaining": used.remaining, "RateLimit-Reset": used.reset} {
			w.Header().Set(name, strconv.Itoa(n))
		}
		r = r.WithContext(principal.With(r.Context(), p))
		if !e.writes() {
			next.ServeHTTP(w, r)
			return
		}
		t.serveWrite(w, r, p, e, next)
	}))
}

// serveWrite holds the answer back until the write is recorded: a client may
// ask for the state of the task at once, and that looks in the record.
func (t *Tokens) serveWrite(w http.ResponseWriter, r *http.Request, p principal.Principal, e *entry, next http.Handler) {
	held := &heldAnswer{ResponseWriter: w, status: http.StatusOK}
	done := false
	defer func() {
		if !done { // a panic, which goes on: the write may have been made
			t.recordWrite(r, p, e, http.StatusInternalServerError, nil)
		}
	}()
	next.ServeHTTP(held, r)
	done = true
	var body []byte
	if strings.Contains(w.Header().Get("Content-Type"), "application/json") {
		body = held.body.Bytes()
	}
	t.recordWrite(r, p, e, held.status, body)
	w.WriteHeader(held.status)
	_, _ = w.Write(held.body.Bytes())
}

type heldAnswer struct {
	http.ResponseWriter
	status  int
	written bool
	body    bytes.Buffer
}

func (h *heldAnswer) WriteHeader(status int) {
	if !h.written && status >= 200 {
		h.status, h.written = status, true
	}
}

func (h *heldAnswer) Write(b []byte) (int, error) {
	h.written = true
	return h.body.Write(b)
}

// inScope applies the limits of a token to one request, before the handler
// runs, and leaves the body to be read again. When a lookup fails the request
// is refused.
func (t *Tokens) inScope(r *http.Request, p principal.Principal, e *entry, values map[string]string) error {
	err := (&inspection{t: t, r: r, p: p, e: e}).run(values)
	if err == nil {
		return nil
	}
	refused, ok := errors.AsType[*Refusal](err)
	if !ok {
		t.Log.Error("cannot check the scope of an API token", "entry", e.id, "error", err)
		refused = &Refusal{Status: http.StatusServiceUnavailable, Message: unverifiable}
	}
	known := *refused
	known.tokenID, known.tenant, known.entry = p.TokenID, p.Tenant, e.id
	return &known
}

type inspection struct {
	t *Tokens
	r *http.Request
	p principal.Principal
	e *entry

	values  map[string]string // decoded
	visible map[string]bool
	body    map[string][]any
	read    bool
}

func (in *inspection) run(raw map[string]string) error {
	t, e, p, ctx := in.t, in.e, in.p, in.r.Context()

	// The handler gets values decoded once. One that is still escaped would be
	// something else to a handler that decodes again, so it is refused.
	malformed := invalid()
	malformed.reason = "invalid"
	in.values = make(map[string]string, len(raw))
	for name, v := range raw {
		s, ok := unescape(v)
		if !ok || strings.Contains(s, "%") {
			return malformed
		}
		in.values[name] = s
	}
	if e.perimeter == everywhere && !p.Connections.All {
		return &Refusal{Status: http.StatusForbidden, Message: fleetOnly}
	}

	// The connection the request is about. One that is declared but missing is
	// refused.
	var named []any
	switch {
	case e.connection != "":
		if in.values[e.connection] == "" {
			return malformed
		}
		named = []any{in.values[e.connection]}
	case e.vmKey != "":
		key, ok := parseKey(in.values[e.vmKey])
		if !ok {
			return malformed
		}
		named = []any{key.Connection}
	case e.connectionField.name != "":
		var err error
		if named, err = in.field(e.connectionField); err != nil {
			return err
		}
		if len(named) == 0 {
			return outside(nil)
		}
	}
	// And any other it names.
	for _, f := range e.otherConnections {
		more, err := in.field(f)
		if err != nil {
			return err
		}
		named = append(named, more...)
	}
	for _, id := range named {
		if err := in.sees(id); err != nil {
			return err
		}
	}

	if e.cluster || e.guest != nil {
		inVDC := false
		if p.Tenant != authz.DefaultTenant {
			var err error
			if inVDC, err = t.Tenants.InVDC(ctx, p.Tenant); err != nil {
				return err
			}
		}
		if inVDC && e.cluster {
			return &Refusal{Status: http.StatusForbidden, Message: clusterObject}
		}
		if inVDC {
			if err := in.guests(malformed); err != nil {
				return err
			}
		}
	}
	return in.creator()
}

// guests checks the guests the request names against the tenant's virtual
// datacenters.
func (in *inspection) guests(malformed *Refusal) error {
	g, from := Guests{}, in.e.guest
	switch {
	case from.key != "":
		var ok bool
		if g, ok = parseKey(in.values[from.key]); !ok {
			return malformed
		}
	case from.field.name != "":
		g.Connection = in.values[from.connection]
		ids, err := in.field(from.field)
		if err != nil {
			return err
		}
		g.VMIDs = vmids(ids)
	default:
		g = Guests{Connection: in.values[from.connection], Type: in.values[from.kind], Node: in.values[from.node],
			VMIDs: []string{in.values[from.vmid]}, MayMove: from.mayMove}
		if g.Type == "" || g.Node == "" || g.VMIDs[0] == "" {
			return malformed
		}
	}
	if g.Connection == "" {
		return malformed
	}
	if err := in.sees(g.Connection); err != nil {
		return err
	}
	if len(g.VMIDs) == 0 {
		return &Refusal{Status: http.StatusForbidden, Message: guestOutside}
	}
	g.Tenant = in.p.Tenant
	err := in.t.Tenants.CheckGuests(in.r.Context(), g)
	if err == nil {
		return nil
	}
	if refused, ok := errors.AsType[*Refusal](err); ok {
		return refused
	}
	in.t.Log.Error("cannot check the guests of an API token request", "entry", in.e.id, "error", err)
	return &Refusal{Status: http.StatusServiceUnavailable, Message: guestUnknown}
}

// vmids reads guest numbers, also from a list with commas as vzdump takes.
// It returns none when any of them is not a number.
func vmids(values []any) []string {
	var out []string
	for _, v := range values {
		var s string
		switch v := v.(type) {
		case string:
			s = v
		case json.Number:
			if f, err := v.Float64(); err == nil { // otherwise no VM has it
				s = strconv.FormatFloat(f, 'f', -1, 64)
			}
		}
		for part := range strings.SplitSeq(s, ",") {
			part = strings.TrimSpace(part)
			if part == "" || strings.Trim(part, "0123456789") != "" {
				return nil
			}
			out = append(out, part)
		}
	}
	return out
}

// parseKey reads "connection:type:node:vmid".
func parseKey(s string) (Guests, bool) {
	parts := strings.Split(s, ":")
	if len(parts) != 4 || slices.Contains(parts, "") {
		return Guests{}, false
	}
	return Guests{Connection: parts[0], Type: parts[1], Node: parts[2], VMIDs: parts[3:]}, true
}

// creator checks that the user behind the token still holds the rights the
// request relies on, so a token never outlives them.
func (in *inspection) creator() error {
	scope, permission := in.t.lost(in.r.Context(), in.p, in.e)
	switch {
	case scope != "":
		return &Refusal{Status: http.StatusForbidden, Message: creatorLost, body: struct {
			Error string `json:"error"`
			Scope string `json:"scope"`
		}{creatorLost, scope}}
	case permission != "":
		return &Refusal{Status: http.StatusForbidden, Message: creatorLost, body: struct {
			Error      string `json:"error"`
			Permission string `json:"permission"`
		}{creatorLost, permission}}
	}
	return nil
}

// lost returns the first scope or permission that an entry needs and the user
// behind the token no longer holds. One that cannot be looked up counts as lost.
func (t *Tokens) lost(ctx context.Context, p principal.Principal, e *entry) (scope, permission string) {
	check := func(ok bool, err error) bool {
		if err != nil {
			t.Log.Error("cannot check the creator of an API token", "entry", e.id, "error", err)
		}
		return ok && err == nil
	}
	checked := e.creatorScopes(p)
	for _, id := range checked {
		if !check(t.creatorHoldsScope(ctx, p, id)) {
			return id, ""
		}
	}
	if len(checked) == 0 {
		return "", ""
	}
	for _, id := range e.otherPermissions {
		if p.Holds(id) && !check(t.creatorHoldsPermission(ctx, p, id)) {
			return "", id
		}
	}
	return "", ""
}

// creatorScopes returns the scopes to check: for a write, or for the token of
// a service account, every one that opens the route. For a read, only those
// that show administration data.
func (e *entry) creatorScopes(p principal.Principal) []string {
	var carried []string
	for _, id := range e.scopes {
		if slices.Contains(p.Scopes, id) && (e.writes() || p.ServiceAccountID != "" || is(id, adminData)) {
			carried = append(carried, id)
		}
	}
	if len(carried) == 0 && e.writes() && len(e.scopes) > 0 {
		return e.scopes[:1] // never skip the check of a write
	}
	return carried
}

func (in *inspection) sees(id any) error {
	if in.visible == nil {
		var err error
		if in.visible, err = in.t.Visible(in.r.Context(), in.p); err != nil {
			return err
		}
	}
	if s, ok := id.(string); !ok || !in.visible[s] {
		return outside(id)
	}
	return nil
}

func outside(id any) *Refusal {
	if _, ok := id.(string); !ok {
		id = nil
	}
	return &Refusal{Status: http.StatusForbidden, Message: notInScope, body: struct {
		Error      string `json:"error"`
		Connection any    `json:"connection"`
	}{notInScope, id}}
}

// field returns every value a request gives a field. Missing, null and "" are
// no value.
func (in *inspection) field(f field) ([]any, error) {
	var out []any
	if f.in == inQuery {
		for _, v := range in.r.URL.Query()[f.name] {
			if v != "" {
				out = append(out, v)
			}
		}
		return out, nil
	}
	if !in.read {
		raw, err := io.ReadAll(in.r.Body)
		if err != nil {
			// Node checks what it can read. Part of a body could hide a name.
			return nil, &Refusal{Status: http.StatusRequestEntityTooLarge, Message: "Request body too large"}
		}
		in.r.Body = io.NopCloser(bytes.NewReader(raw))
		in.body, in.read = members(raw), true
	}
	for name, values := range in.body {
		if strings.EqualFold(name, f.name) {
			for _, v := range values {
				if v != nil && v != "" {
					out = append(out, v)
				}
			}
		}
	}
	return out, nil
}

// members reads the fields of the JSON object that starts a body, and nothing
// from any other body, which is for the handler to refuse. It keeps every
// value of a repeated name, and field ignores case, because a Go handler that
// decodes into a struct takes any spelling: the value checked must not differ
// from the value used. Node's handlers see only the exact name.
func members(raw []byte) map[string][]any {
	d := json.NewDecoder(bytes.NewReader(raw))
	// A number too large for a float must not end the reading: a handler that
	// has no use for it still reads the fields around it.
	d.UseNumber()
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return nil
	}
	out := map[string][]any{}
	for d.More() {
		name, err := d.Token()
		if err != nil {
			return nil
		}
		var value any
		if err := d.Decode(&value); err != nil {
			return nil
		}
		if s, ok := name.(string); ok {
			out[s] = append(out[s], value)
		}
	}
	if _, err := d.Token(); err != nil {
		return nil
	}
	return out
}

// recordDenied writes a refusal to the audit log. A failure to do so never
// changes the answer.
func (t *Tokens) recordDenied(r *http.Request, secret string, refused *Refusal) {
	reason := refused.reason
	if reason == "" {
		reason = refused.Message
	}
	e := Event{Action: "apitoken.denied", Tenant: refused.tenant, TokenID: refused.tokenID, Failed: true,
		Details: map[string]any{"status": refused.Status, "reason": reason}}
	if e.Tenant == "" {
		e.Tenant = authz.DefaultTenant
	}
	if refused.entry != "" {
		e.Details["entry"] = refused.entry
	}
	if prefix := prefixOf(secret); prefix != "" { // never the secret
		e.Details["tokenPrefix"] = prefix
	}
	t.record(r, e)
}

// recordWrite writes a change made with a token to the audit log.
func (t *Tokens) recordWrite(r *http.Request, p principal.Principal, e *entry, status int, body []byte) {
	details := map[string]any{"entry": e.id, "method": r.Method, "path": r.URL.EscapedPath(), "httpStatus": status}
	one, many := taskIDs(body)
	details["upid"] = one
	if many != nil {
		details["upids"] = many
	}
	t.record(r, Event{Action: "apitoken.write", Tenant: p.Tenant, TokenID: p.TokenID, ResourceType: "api_token", ResourceID: p.TokenID,
		Failed: status < 200 || status > 299, Details: details})
}

func (t *Tokens) record(r *http.Request, e Event) {
	// A client that hangs up must not keep its request out of the log.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	if err := t.Journal.Record(ctx, nil, e); err != nil {
		t.Log.Error("cannot record an API token request", "action", e.Action, "error", err)
	}
}

// taskIDs finds the Proxmox tasks an answer names: data, data.upid, and
// data.tasks[].upid. The task route lets a token read the tasks recorded as
// its own, so a handler that tokens can reach must never copy input from the
// request into these places.
func taskIDs(body []byte) (one any, many []string) {
	var answer struct {
		Data any `json:"data"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return nil, nil
	}
	upid := func(v any) (string, bool) {
		s, ok := v.(string)
		return s, ok && strings.HasPrefix(s, "UPID:")
	}
	if s, ok := upid(answer.Data); ok {
		return s, nil
	}
	data, _ := answer.Data.(map[string]any)
	if s, ok := upid(data["upid"]); ok {
		one = s
	}
	if tasks, ok := data["tasks"].([]any); ok {
		many = []string{}
		for _, task := range tasks {
			fields, _ := task.(map[string]any)
			if s, ok := upid(fields["upid"]); ok {
				many = append(many, s)
			}
		}
	}
	return one, many
}
