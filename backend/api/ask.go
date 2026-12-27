package api

import (
	"bytes"
	"cmp"
	"context"
	"net/http"
	"runtime/debug"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Credential says as whom a question is asked. The zero value is nobody.
type Credential struct {
	cookie bool
	token  string
}

// TheCookie asks with the cookies of the request that the question comes from,
// and so as the user who is signed in there.
var TheCookie = Credential{cookie: true}

// Bearer asks with an API token.
func Bearer(token string) Credential { return Credential{token: token} }

// Question is a request to a route from inside the program.
type Question struct {
	Method string
	Path   string // with its query, and with each part escaped
	Header http.Header
	Body   []byte // JSON, unless Header names another type
	As     Credential
	// Returned, if set, is called once the route has returned, or will not be
	// asked. That is before Ask answers, and later than that for a change that
	// goes on.
	Returned func()
}

// Answered is what the route said.
type Answered struct {
	Status int
	Header http.Header // also with the cookies it sets
	Body   []byte
}

// passedOn are the headers that a question takes from the request it comes
// from. A route sees the real client, for its limits, its audit row and its
// language.
var passedOn = []string{"User-Agent", "Accept-Language", "X-Forwarded-For", "X-Forwarded-Proto"}

// Ask answers a question that a request brought up, as if it had come in from
// outside: with every check, audit row and OnChange of its route. The route
// sees the client of that request, and exactly one credential.
//
// It starts from an empty context. That of the request knows of a row for its
// own route, so a change made from it could lose its own. Only the mark for the
// audit log goes along.
//
// Reading ends when ctx ends. A change goes on: it is not cut in half. Either
// way the answer is then 504. As for any answer above 499, nobody knows whether
// a change was made.
//
// Whether the request came from a page of another site must be judged before:
// the route no longer sees where it came from.
func (k *Kit) Ask(ctx context.Context, from *http.Request, q Question) *Answered {
	returned := q.Returned
	if returned == nil {
		returned = func() {}
	}
	late := refused(http.StatusGatewayTimeout, "No answer in time")
	if ctx.Err() != nil {
		returned()
		return late
	}
	own, over := audit.WithMark(context.Background(), ctx)
	if q.Method == http.MethodGet || q.Method == http.MethodHead {
		own = until{ctx, own}
	}
	r, err := http.NewRequestWithContext(own, q.Method, q.Path, bytes.NewReader(q.Body))
	if err != nil {
		k.Log.Error("cannot ask a route", "method", q.Method, "error", err)
		returned()
		return refused(http.StatusInternalServerError, "Server error")
	}
	r.Host, r.RemoteAddr, r.TLS, r.RequestURI = from.Host, from.RemoteAddr, from.TLS, q.Path
	if q.Header != nil {
		r.Header = q.Header.Clone()
	}
	if len(q.Body) > 0 && r.Header.Get("Content-Type") == "" {
		r.Header.Set("Content-Type", "application/json")
	}
	take := func(name string, may bool) {
		r.Header.Del(name)
		if sent := from.Header[name]; may && sent != nil {
			r.Header[name] = slices.Clone(sent)
		}
	}
	for _, name := range passedOn {
		take(name, true)
	}
	take("Cookie", q.As.cookie)
	r.Header.Del("Authorization")
	if q.As.token != "" {
		r.Header.Set("Authorization", "Bearer "+q.As.token)
	}

	answer := make(chan *Answered, 1)
	go func() {
		a := k.answered(r)
		over()
		returned()
		answer <- a
	}()
	select {
	case a := <-answer:
		return a
	case <-ctx.Done():
		return late
	}
}

// answered sends a request to its route. Over HTTP a crash ends one request, and
// here it would end the server.
func (k *Kit) answered(r *http.Request) (a *Answered) {
	defer func() {
		if p := recover(); p != nil {
			k.Log.Error("a route broke off", "method", r.Method, "path", r.URL.Path, "panic", p, "stack", string(debug.Stack()))
			a = refused(http.StatusInternalServerError, "Server error")
		}
	}()
	p := &paper{head: http.Header{}}
	k.Answer(p, r)
	return &Answered{Status: cmp.Or(p.status, http.StatusOK), Header: p.head, Body: p.body.Bytes()}
}

func refused(status int, message string) *Answered {
	p := &paper{head: http.Header{}}
	web.Fail(p, status, message)
	return &Answered{Status: p.status, Header: p.head, Body: p.body.Bytes()}
}

// until is a context that ends with one context and has the values of another.
type until struct {
	context.Context
	values context.Context
}

func (u until) Value(key any) any { return u.values.Value(key) }
