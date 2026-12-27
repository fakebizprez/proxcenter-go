package mcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime/debug"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const largest = 1 << 20 // bytes of a request

// visit is one request of an agent.
type visit struct {
	r       *http.Request
	secret  string
	caller  principal.Principal
	setting setting // once offered has read it
	place   *place  // once the tool has one
}

type visitKey struct{}

func visitOf(ctx context.Context) *visit { return ctx.Value(visitKey{}).(*visit) }

// ServeHTTP lets in who has a token, and gives the request to the library. The
// session cookie is never looked at.
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", unkept)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if web.ForeignOrigin(r, s.Getenv("NEXTAUTH_URL"), s.Getenv("APP_URL")) {
		s.Log.Warn("a page of another site asked for tools", "origin", r.Header.Get("Origin"))
		web.JSON(w, http.StatusForbidden, map[string]string{"error": "Cross-origin request refused", "code": "CROSS_ORIGIN_REQUEST"})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		web.Fail(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r = audit.Attach(r)
	caller, err := s.Tokens.Identify(r, "mcp")
	if refused, ok := errors.AsType[*apitoken.Refusal](err); ok {
		refused.Write(w)
		return
	}
	if err != nil {
		web.ServerError(w, r, s.Log, err)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, largest))
	if errors.As(err, new(*http.MaxBytesError)) {
		web.Fail(w, http.StatusRequestEntityTooLarge, "Request body too large")
		return
	}
	if err != nil {
		web.Fail(w, http.StatusBadRequest, "The request body cannot be read")
		return
	}
	// The library takes a list of calls from clients that name no version, and
	// that would go around the limits.
	if bytes.HasPrefix(bytes.TrimLeft(body, " \t\r\n"), []byte("[")) {
		web.Fail(w, http.StatusBadRequest, "Send one call in each request")
		return
	}
	if body, err = oneCall(body); err != nil {
		web.Fail(w, http.StatusBadRequest, err.Error())
		return
	}
	audit.SetActor(r.Context(), audit.Actor{TokenID: caller.TokenID, Tenant: caller.Tenant})
	secret, _ := apitoken.SecretOf(r)
	v := &visit{r: r, secret: secret, caller: caller}
	own := r.WithContext(context.WithValue(r.Context(), visitKey{}, v))
	own.Body = io.NopCloser(bytes.NewReader(body))
	s.tools.ServeHTTP(notKept{w}, own)
}

const unkept = "no-store"

// notKept keeps every answer out of caches. The library says something else.
type notKept struct{ http.ResponseWriter }

func (w notKept) WriteHeader(status int) {
	w.Header().Set("Cache-Control", unkept)
	w.ResponseWriter.WriteHeader(status)
}

func (w notKept) Write(b []byte) (int, error) {
	w.Header().Set("Cache-Control", unkept)
	return w.ResponseWriter.Write(b)
}

// private says of each result that it is for this caller only. Without it any
// proxy may keep the list of tools, and give it to others.
func private(_ context.Context, _ sdk.Request, c *sdk.Cacheable) {
	c.CacheScope, c.TTLMs = "private", 0
}

// only lets through what this server offers, which is tools, and of those only
// the ones the token of the caller can use. It also ends one call instead of the
// server when something in it crashes: over HTTP Go does that by itself, but the
// library runs each call beside the request.
func (s *server) only(next sdk.MethodHandler) sdk.MethodHandler {
	return func(ctx context.Context, method string, r sdk.Request) (result sdk.Result, err error) {
		defer func() {
			if p := recover(); p != nil {
				s.Log.Error("a tool broke off", "method", method, "panic", p, "stack", string(debug.Stack()))
				result, err = nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "Server error"}
				if method == "tools/call" {
					result, err = failed("%s", brokeOff), nil
				}
			}
		}()
		if offers[method] == nil {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: fmt.Sprintf("%q is not supported: this server has only tools", method)}
		}
		switch method {
		case "tools/list":
			offered, err := s.offered(ctx, visitOf(ctx), tools)
			if err != nil {
				return nil, s.unknown(err)
			}
			result, err := next(ctx, method, r)
			if list, ok := result.(*sdk.ListToolsResult); ok && err == nil {
				mine := []*sdk.Tool{}
				for _, t := range list.Tools {
					if offered[t.Name] {
						mine = append(mine, t)
					}
				}
				list.Tools = mine
			}
			return result, err
		case "tools/call":
			name := r.GetParams().(*sdk.CallToolParamsRaw).Name
			named := slices.DeleteFunc(slices.Clone(tools), func(t *tool) bool { return t.name != name })
			offered, err := s.offered(ctx, visitOf(ctx), named)
			if err != nil {
				return nil, s.unknown(err)
			}
			if !offered[name] {
				// As for a name that is nowhere.
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: fmt.Sprintf("unknown tool %q", name)}
			}
		}
		return next(ctx, method, r)
	}
}

// unknown is the answer when it cannot be found out what a token may use.
func (s *server) unknown(err error) error {
	s.Log.Error("cannot find out which tools a token has", "error", err)
	return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "Server error"}
}
