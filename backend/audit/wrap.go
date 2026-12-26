package audit

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	maxBody    = 64 << 10 // the largest request body looked at
	maxRequest = 8192     // the longest redacted request kept in a row
	maxError   = 500
)

// Route says what the rows of a route look like.
type Route struct {
	Category string
	// Action comes from the method when empty.
	Action       string
	ResourceType string
	// ResourceParam is the path parameter with the id of the resource.
	ResourceParam string
	// ResourceTypeParam is the path parameter with the type of the resource. It
	// goes before ResourceType.
	ResourceTypeParam string
	// ResourceBodyField is the field of the body with the id, for a route that
	// creates the resource.
	ResourceBodyField string
	// ResourceNameBodyField is the field of the body with the name. It is what the
	// request says, so a name from Called goes before it.
	ResourceNameBodyField string
	// OmitRequestBody keeps the body out of the row, for credentials that no key
	// name gives away.
	OmitRequestBody bool
}

// Wrap makes sure that a route leaves a row, also when it refuses, fails or
// panics. It writes nothing when h calls Record itself, for a 401, which has
// no actor, and for a redirect.
//
// h runs to its end when the client leaves, as in Node, so that a change is
// not cut in half and the row tells its real result. Node writes the row
// before a streamed answer starts, and Go writes it when h returns.
func (l *Log) Wrap(route Route, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = attach(r.WithContext(context.WithoutCancel(r.Context())))
		s := scopeOf(r.Context())
		c := call{route: route, r: r, method: r.Method}
		if !route.OmitRequestBody {
			c.body, c.hasBody = captureBody(r)
		}
		res := &response{ResponseWriter: w}

		returned := false
		defer func() {
			if returned {
				return
			}
			// Panicking again from here keeps the original stack.
			if p := recover(); p != nil {
				if !s.explicit.Load() {
					l.writeRow(c, http.StatusInternalServerError, truncate(panicText(p), maxError))
				}
				panic(p)
			}
		}()
		h.ServeHTTP(res, r)
		returned = true

		status := cmp.Or(res.status, http.StatusOK)
		if !s.explicit.Load() && status != http.StatusUnauthorized && (status < 300 || status >= 400) {
			l.writeRow(c, status, res.errorText())
		}
		res.release(func(text string) string {
			tenant := s.who().Tenant
			if l.HideHosts == nil || tenant == "" || tenant == defaultTenant {
				return text
			}
			return l.HideHosts(r.Context(), tenant, text)
		})
	})
}

type call struct {
	route   Route
	r       *http.Request
	method  string
	body    any
	hasBody bool
}

func (l *Log) writeRow(c call, status int, message string) {
	params := pathParams(c.r)
	e := Entry{Category: c.route.Category, Action: c.route.Action, Status: Success, Error: message}
	if e.Action == "" {
		e.Action = defaultAction(c.method)
	}
	if status >= 400 {
		e.Status = Failure
	}
	e.ResourceType = cmp.Or(paramID(params[c.route.ResourceTypeParam]), c.route.ResourceType)
	if e.Category == "vms" && e.ResourceType == "lxc" {
		e.Category = "containers"
	}
	body, _ := c.body.(object)
	if e.ResourceID = paramID(params[c.route.ResourceParam]); e.ResourceID == "" && c.route.ResourceBodyField != "" {
		e.ResourceID = bodyID(body.values[c.route.ResourceBodyField])
	}
	if c.route.ResourceNameBodyField != "" {
		e.ResourceName, _ = body.values[c.route.ResourceNameBodyField].(string)
	}
	about := scopeOf(c.r.Context()).what()
	e.ResourceType, e.ResourceID, e.ResourceName = cmp.Or(about.kind, e.ResourceType), cmp.Or(about.id, e.ResourceID), cmp.Or(about.name, e.ResourceName)
	e.Details = map[string]any{
		"route": c.r.URL.EscapedPath(), "method": c.method, "httpStatus": status,
		"params": params, "query": query(c.r.URL.RawQuery),
	}
	if about.name != "" {
		e.Details["nameFromServer"] = true // and not what somebody wrote into the body
	}
	if c.hasBody {
		if text := stringify(c.body, true); jsLen(text) > maxRequest {
			e.Details["requestTruncated"] = true
		} else {
			e.Details["request"] = json.RawMessage(text)
		}
	}
	if _, err := l.Record(c.r.Context(), e); err != nil {
		// The answer is already decided.
		l.log.Error("cannot write the audit row of a request", "method", c.method, "path", c.r.URL.Path, "error", err)
	}
}

func defaultAction(method string) string {
	switch method {
	case http.MethodPost:
		return "create"
	case http.MethodPut, http.MethodPatch:
		return "update"
	case http.MethodDelete:
		return "delete"
	}
	return "read"
}

// captureBody reads a small JSON body and puts it back for the handler.
// Anything else is left alone: an upload can be gigabytes.
func captureBody(r *http.Request) (any, bool) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Body == nil ||
		!isJSON(r.Header) || r.ContentLength <= 0 || r.ContentLength > maxBody {
		return nil, false
	}
	sent, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	var rest io.Reader = r.Body
	if err != nil {
		rest = failing{err} // the handler sees the same failure
	}
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(sent), rest), r.Body}
	if err != nil {
		return nil, false
	}
	return parse(sent)
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }

func isJSON(h http.Header) bool {
	return strings.Contains(strings.ToLower(h.Get("Content-Type")), "application/json")
}

// pathParams returns the parameters of the matched route: text, or a list for
// the rest of a path.
func pathParams(r *http.Request) map[string]any {
	params := map[string]any{}
	for part := range strings.SplitSeq(r.Pattern, "/") {
		name, ok := strings.CutPrefix(part, "{")
		if !ok || name == "$}" {
			continue
		}
		name = strings.TrimSuffix(name, "}")
		if rest, ok := strings.CutSuffix(name, "..."); ok {
			if v := r.PathValue(rest); v != "" {
				params[rest] = strings.Split(v, "/")
			}
			continue
		}
		params[name] = r.PathValue(name)
	}
	return params
}

func paramID(v any) string {
	if list, ok := v.([]string); ok {
		return strings.Join(list, "/")
	}
	s, _ := v.(string)
	return s
}

// bodyID reads an id from the body: text, a number, or a list of them.
func bodyID(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case float64:
		if s := number(v); s != "null" {
			return s
		}
	case []any:
		parts := make([]string, len(v))
		for i := range v {
			parts[i] = text(v[i])
		}
		return strings.Join(parts, "/")
	}
	return ""
}

// query reads the query as a browser does. url.ParseQuery drops what it finds
// malformed, which would leave it out of the row.
func query(raw string) map[string]any {
	found := map[string]any{}
	for pair := range strings.SplitSeq(raw, "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		k = formDecode(k)
		found[k] = mask(k, formDecode(v))
	}
	return found
}

func formDecode(s string) string {
	s = strings.ReplaceAll(s, "+", " ")
	if !strings.Contains(s, "%") {
		return strings.ToValidUTF8(s, "\ufffd")
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if c, err := url.PathUnescape(s[i : i+3]); err == nil {
				b.WriteString(c)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return strings.ToValidUTF8(b.String(), "\ufffd")
}

func panicText(p any) string {
	if err, ok := p.(error); ok {
		return err.Error()
	}
	return fmt.Sprint(p)
}

// response remembers the status, and holds back a JSON error until its row is
// written and the names of hosts are removed from it.
type response struct {
	http.ResponseWriter
	status int
	held   *bytes.Buffer
}

// Unwrap lets http.ResponseController reach the connection.
func (w *response) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *response) WriteHeader(status int) {
	if status < 200 && status != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	if w.status != 0 {
		return
	}
	w.status = status
	if status >= 400 && isJSON(w.Header()) {
		w.held = &bytes.Buffer{}
		return
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *response) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.held != nil {
		return w.held.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

// Flush implements http.Flusher.
func (w *response) Flush() { _ = w.FlushError() }

// FlushError is what http.ResponseController calls.
func (w *response) FlushError() error {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.held != nil {
		return nil
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// errorText is the error, or else the message, of a JSON error.
func (w *response) errorText() string {
	if w.held == nil {
		return ""
	}
	v, _ := parse(w.held.Bytes())
	body, _ := v.(object)
	for _, key := range []string{"error", "message"} {
		if s, ok := body.values[key].(string); ok {
			return truncate(s, maxError)
		}
	}
	return ""
}

// release sends what was held back, with hide applied to its texts.
func (w *response) release(hide func(string) string) {
	if w.held == nil {
		return
	}
	out := w.held.Bytes()
	if v, _ := parse(out); v != nil {
		if body, ok := v.(object); ok {
			changed := false
			for _, key := range []string{"error", "message"} {
				if s, ok := body.values[key].(string); ok {
					if hidden := hide(s); hidden != s {
						body.values[key], changed = hidden, true
					}
				}
			}
			if changed {
				out = []byte(stringify(body, false))
				w.Header().Del("Content-Length")
			}
		}
	}
	w.ResponseWriter.WriteHeader(w.status)
	_, _ = w.ResponseWriter.Write(out)
}
