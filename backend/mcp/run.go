package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/once"
)

const (
	longestRead   = 60 * time.Second
	longestChange = 10 * time.Minute

	perToken = 4 // tools at once
	forAll   = 32
)

// room counts the tools that are at work.
type room struct {
	mu  sync.Mutex
	all int
	of  map[string]int // by token
}

// enter takes a place for a tool, unless there is none.
func (r *room) enter(token string) (leave func(), ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.all >= forAll || r.of[token] >= perToken {
		return nil, false
	}
	if r.of == nil {
		r.of = map[string]int{}
	}
	r.all++
	r.of[token]++
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.all--
		if r.of[token]--; r.of[token] == 0 {
			delete(r.of, token)
		}
	}, true
}

// call uses a tool. What goes wrong is the answer of the tool and not an error
// of the protocol, so that the model can read it.
func (s *server) call(ctx context.Context, t *tool, raw json.RawMessage) *sdk.CallToolResult {
	v := visitOf(ctx)
	leave, ok := s.room.enter(v.caller.TokenID)
	if !ok {
		return failed("Too many tools at once. Try again in a moment.")
	}
	defer leave()
	g, err := t.read(raw)
	if err != nil {
		return failed("%s", err)
	}
	r, err := t.request(g)
	if err != nil {
		return failed("%s", err)
	}
	if t.reads() {
		// Reading ends when the client leaves.
		ctx, stop := context.WithTimeout(v.r.Context(), longestRead)
		defer stop()
		return t.answer(g, s.ask(ctx, v, r.question()))
	}
	return s.change(v, t, g, r)
}

// change sends a change to its route, once, and asks before when it has to. It
// goes on when the client leaves. Whatever comes back, nothing is sent again or
// undone: that is for the route.
func (s *server) change(v *visit, t *tool, g given, r *request) *sdk.CallToolResult {
	ctx, stop := context.WithTimeout(context.WithoutCancel(v.r.Context()), longestChange)
	defer stop()
	ctx, done := audit.WithMCP(ctx, t.name)
	defer done()
	if t.asksWith(v.setting) {
		if first := s.confirmed(ctx, v, t, g, r); first != nil {
			return first
		}
	}
	q := r.question()
	if t.keyed() {
		q.Header = http.Header{once.Header: {g.key}}
	}
	return t.answer(g, s.ask(ctx, v, q))
}

// ask sends a request to its route with the token of the caller.
func (s *server) ask(ctx context.Context, v *visit, q api.Question) *api.Answered {
	q.As = api.Bearer(v.secret)
	return s.Ask(ctx, v.r, q)
}

func said(text string) *sdk.CallToolResult {
	return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: text}}}
}

func failed(format string, a ...any) *sdk.CallToolResult {
	r := said(fmt.Sprintf(format, a...))
	r.IsError = true
	return r
}
