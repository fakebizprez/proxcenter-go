package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

const longestRead = 60 * time.Second

// call uses a tool. What goes wrong is the answer of the tool and not an error
// of the protocol, so that the model can read it.
func (s *server) call(ctx context.Context, t *tool, raw json.RawMessage) *sdk.CallToolResult {
	v := visitOf(ctx)
	g, err := t.read(raw)
	if err != nil {
		return failed("%s", err)
	}
	r, err := t.request(g)
	if err != nil {
		return failed("%s", err)
	}
	// Reading ends when the client leaves.
	ctx, stop := context.WithTimeout(v.r.Context(), longestRead)
	defer stop()
	return t.answer(g, s.ask(ctx, v, r.question()))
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
