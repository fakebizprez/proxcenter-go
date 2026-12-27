package portal

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/once"
)

// question is a request to a route. get, post, put, patch and del make one from
// the pieces of its path: a piece of the route, a value, a piece of the route, and
// so on. A value is escaped, whatever is in it.
//
//	get("/api/v1/vdcs/", v.vdc.ID, "/public-ips")
//	get("/api/v1/vms").where("vmids", v.param("number"))
//	post("/api/v1/templates/deploy").with(plan).once()
type question struct {
	method, route, path string // route has {} in place of each value
	query               url.Values
	kind                string // of the body, when it is not JSON
	body                []byte
	headers             http.Header // of its own, see header
	key                 bool
	most                time.Duration // that the page waits, see within
	nothing             bool          // a value names nothing
	mistake             error         // of the page
}

func get(path ...string) question   { return ques(http.MethodGet, path) }
func post(path ...string) question  { return ques(http.MethodPost, path) }
func put(path ...string) question   { return ques(http.MethodPut, path) }
func patch(path ...string) question { return ques(http.MethodPatch, path) }
func del(path ...string) question   { return ques(http.MethodDelete, path) }

func ques(method string, path []string) question {
	q := question{method: method, query: url.Values{}}
	for i, piece := range path {
		if i%2 == 1 {
			q.nothing = q.nothing || piece == "" || piece == "." || piece == ".."
			q.route += "{}"
			q.path += url.PathEscape(piece)
			continue
		}
		if i > 0 && !strings.HasPrefix(piece, "/") || i+1 < len(path) && !strings.HasSuffix(piece, "/") {
			q.mistake = errors.New("a value is not a whole part of the path")
		}
		q.route += piece
		q.path += piece
	}
	return q
}

// where adds values after the question mark: names and values, in turns.
func (q question) where(pairs ...string) question {
	query := url.Values{}
	for name, values := range q.query {
		query[name] = slices.Clone(values)
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		query.Add(pairs[i], pairs[i+1])
	}
	q.query = query
	return q
}

// with sends a value as JSON.
func (q question) with(body any) question {
	raw, err := json.Marshal(body)
	if err != nil {
		q.mistake = err
	}
	q.body = raw
	return q
}

// typed sends values as a form, for the few routes that take one.
func (q question) typed(values url.Values) question {
	q.body, q.kind = []byte(values.Encode()), "application/x-www-form-urlencoded"
	return q
}

// once sends the key of the form, so that the same form makes one thing however
// often it is sent. Its form comes from v.makes. The route must take keys, see
// docs/safe-retries.md.
func (q question) once() question {
	q.key = true
	return q
}

// header sends a value that a route takes only there, such as a secret that must be in
// no address.
func (q question) header(name, value string) question {
	q.headers = q.headers.Clone()
	if q.headers == nil {
		q.headers = http.Header{}
	}
	q.headers.Set(name, value)
	return q
}

// within waits only so long. It is for what a page can do without.
func (q question) within(most time.Duration) question {
	q.most = most
	return q
}

func (q question) reads() bool { return q.method == http.MethodGet }

// none is for an answer that does not matter.
type none struct{}

// accepted says whether a route began something. It answers 202 then, and 200 when all
// was already as somebody wants it.
type accepted bool

// data is the form that most routes answer in.
type data[T any] struct {
	Data T `json:"data"`
}

// ask sends a question to a route of the server, as the visitor. It returns the
// answer, or what to say in its place. The route must be in the list of the page. A
// file comes as []byte.
func ask[T any](v *visit, q question) (out T, no *problem) {
	a, err := v.call(q)
	if err != nil {
		if errors.Is(err, errNothing) {
			return out, v.refused(q, &api.Answered{Status: http.StatusNotFound})
		}
		v.p.log.Error("a page of the portal has a mistake", "page", v.r.Pattern, "asks", q.method+" "+q.route, "error", err)
		return out, v.refused(q, &api.Answered{Status: http.StatusInternalServerError, Body: []byte(`{"error":"the page did not ask"}`)})
	}
	if a.Status < 200 || a.Status > 299 {
		return out, v.refused(q, a)
	}
	if !q.reads() {
		v.changes()
	}
	if _, no := any(out).(none); no {
		return out, nil
	}
	if began, ok := any(&out).(*accepted); ok {
		*began = a.Status == http.StatusAccepted
		return out, nil
	}
	if file, ok := any(&out).(*[]byte); ok {
		*file = a.Body
		return out, nil
	}
	if len(a.Body) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(a.Body, &out); err != nil {
		v.p.log.Error("a page of the portal cannot read an answer", "page", v.r.Pattern, "asks", q.method+" "+q.route, "error", err)
		if q.reads() {
			var nothing T
			return nothing, v.refused(q, &api.Answered{Status: http.StatusBadGateway})
		}
	}
	return out, nil
}

// unlisted is what the log says when a page asks more than it lists.
const unlisted = "the page does not list this route in asks"

var errNothing = errors.New("a value of the path is empty")

// call sends a question and keeps the cookies that come back.
func (v *visit) call(q question) (*api.Answered, error) {
	switch {
	case q.mistake != nil:
		return nil, q.mistake
	case !slices.Contains(v.asks, q.method+" "+q.route):
		return nil, errors.New(unlisted)
	case q.nothing:
		return nil, errNothing
	}
	limit := v.p.changing
	if q.reads() {
		limit = v.p.reading
	}
	if q.most > 0 {
		limit = min(limit, q.most)
	}
	ctx, done := context.WithTimeout(v.r.Context(), limit)
	defer done()
	header := q.headers.Clone()
	if header == nil {
		header = http.Header{}
	}
	if q.kind != "" {
		header.Set("Content-Type", q.kind)
	}
	if q.key {
		header.Set(once.Header, v.typed("key"))
	}
	path := q.path
	if len(q.query) > 0 {
		path += "?" + q.query.Encode()
	}
	a := v.p.ask(ctx, v.withCookies(), api.Question{Method: q.method, Path: path, Header: header, Body: q.body, As: api.TheCookie})
	v.keep(a.Header.Values("Set-Cookie")...)
	return a, nil
}

// atOnce runs functions beside each other and returns when all are done. Use it
// for questions that do not need each other's answers.
func atOnce(all ...func()) {
	var (
		work   sync.WaitGroup
		broken = make(chan any, len(all))
	)
	for _, f := range all {
		work.Go(func() {
			// Here it would end the server. In the page it ends one request.
			defer func() {
				if p := recover(); p != nil {
					broken <- p
				}
			}()
			f()
		})
	}
	work.Wait()
	select {
	case p := <-broken:
		panic(p)
	default:
	}
}
