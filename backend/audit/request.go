package audit

import (
	"context"
	"maps"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Actor is who sent a request. A caller with an API token has TokenID and no
// user.
type Actor struct {
	UserID, Email, TokenID, Tenant string
}

// scope is what Record knows about the request it runs in.
type scope struct {
	request  *http.Request
	explicit atomic.Bool // the handler wrote its own row

	mu    sync.Mutex
	actor Actor
	about about
}

// about is what the row of Wrap is about, as far as the route says so.
type about struct{ kind, id, name string }

func (s *scope) who() Actor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.actor
}

type (
	scopeKey  struct{}
	originKey struct{}
)

func scopeOf(ctx context.Context) *scope {
	s, _ := ctx.Value(scopeKey{}).(*scope)
	return s
}

// Attach returns r with room for what Record needs to know: the client's
// address, its user agent and the actor. Wrap does this too, so it is for
// routes without Wrap and for what runs before it. Within either, it changes
// nothing: Wrap must see that the handler wrote a row.
func Attach(r *http.Request) *http.Request {
	if scopeOf(r.Context()) != nil {
		return r
	}
	return attach(r)
}

// Later returns r for work that goes on after the answer. A row of that work
// does not stand in for the row of the request itself, as one written by the
// handler does.
func Later(r *http.Request) *http.Request {
	return attach(r.WithContext(context.WithoutCancel(r.Context())))
}

func attach(r *http.Request) *http.Request {
	s := &scope{request: r}
	if outer := scopeOf(r.Context()); outer != nil {
		s.actor = outer.who()
	}
	return r.WithContext(context.WithValue(r.Context(), scopeKey{}, s))
}

// Asked reports whether a request is behind the context, so that a row knows its actor.
func Asked(ctx context.Context) bool { return scopeOf(ctx) != nil }

// HasRow tells Wrap that the request leaves a row of its own, so that Wrap
// writes none. A change made with an API token does: the guard of the token
// writes it.
func HasRow(ctx context.Context) {
	if s := scopeOf(ctx); s != nil {
		s.explicit.Store(true)
	}
}

// Called tells Wrap what the thing is called that a request is about, so that the log
// still says it when the thing is gone. Give it a name that the route has read or
// stored itself, and never one that the request only claims: people read here what was
// done to what.
func Called(ctx context.Context, name string) { setAbout(ctx, about{name: name}) }

// Made is Called for a request that made something. Its row is about the new thing and
// not about what that is in.
func Made(ctx context.Context, kind, id, name string) { setAbout(ctx, about{kind, id, name}) }

func setAbout(ctx context.Context, a about) {
	if s := scopeOf(ctx); s != nil {
		s.mu.Lock()
		s.about = a
		s.mu.Unlock()
	}
}

func (s *scope) what() about {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.about
}

// SetActor names who sent the request of ctx, once the session or the API
// token is checked. Rows written before have no actor and the default tenant.
// It does nothing on a context that did not go through Attach or Wrap.
func SetActor(ctx context.Context, a Actor) {
	if s := scopeOf(ctx); s != nil {
		s.mu.Lock()
		s.actor = a
		s.mu.Unlock()
	}
}

// mark is what rows say about where their action came from: fields of their
// details, which go before what the action itself says there.
type mark map[string]string

type origin struct {
	mark
	over atomic.Bool
}

// WithAssistant marks every row written with the returned context as an action
// of the assistant that a user approved. Call done when the action returns:
// work that goes on after it is no longer part of the action.
func WithAssistant(ctx context.Context, conversationID, actionID string) (_ context.Context, done func()) {
	return mark{"via": "assistant", "conversationId": conversationID, "actionId": actionID}.on(ctx)
}

// WithMCP is the same for a change that an AI agent asked for with a tool of
// backend/mcp.
func WithMCP(ctx context.Context, tool string) (_ context.Context, done func()) {
	return mark{"via": "mcp", "tool": tool}.on(ctx)
}

// WithMark puts the mark of another context, if it has one, on ctx, and nothing
// else of it. The new mark lasts until done is called, whatever becomes of the
// other one.
func WithMark(ctx, from context.Context) (_ context.Context, done func()) {
	o, _ := from.Value(originKey{}).(*origin)
	if o == nil || o.over.Load() {
		return ctx, func() {}
	}
	return o.on(ctx)
}

func (m mark) on(ctx context.Context) (_ context.Context, done func()) {
	o := &origin{mark: m}
	return context.WithValue(ctx, originKey{}, o), func() { o.over.Store(true) }
}

func withOrigin(ctx context.Context, details map[string]any) map[string]any {
	o, _ := ctx.Value(originKey{}).(*origin)
	if o == nil || o.over.Load() {
		return details
	}
	tagged := make(map[string]any, len(details)+len(o.mark))
	maps.Copy(tagged, details)
	for k, v := range o.mark {
		tagged[k] = v
	}
	return tagged
}

// How long the number of trusted proxies is kept. Node can save a new one at
// any time.
const proxiesFor = 30 * time.Second

type proxies struct {
	mu    sync.Mutex
	count int
	until time.Time
}

// ForgetProxies drops the kept number of trusted proxies. Call it when the
// security policies are saved.
func (l *Log) ForgetProxies() {
	l.proxies.mu.Lock()
	l.proxies.until = time.Time{}
	l.proxies.mu.Unlock()
}

func (l *Log) trustedProxies(ctx context.Context, db querier) int {
	l.proxies.mu.Lock()
	count, until := l.proxies.count, l.proxies.until
	l.proxies.mu.Unlock()
	now := time.Now()
	if now.Before(until) {
		return count
	}
	// Not under the lock: a transaction waiting for it can hold the connection
	// this query needs.
	count = 1 // the nginx that ships with ProxCenter
	var saved int
	err := db.QueryRow(ctx, `SELECT login_trusted_proxies FROM security_policies WHERE id = 'default' AND tenant_id = 'default'`).Scan(&saved)
	if err == nil && saved >= 0 {
		count = saved
	}
	l.proxies.mu.Lock()
	l.proxies.count, l.proxies.until = count, now.Add(proxiesFor)
	l.proxies.mu.Unlock()
	return count
}

// ClientIP returns the address of the client, or "" when it is not known.
//
// Each reverse proxy adds the address it was called from to X-Forwarded-For.
// With n trusted proxies the client is the n-th entry from the right, and what
// is further left was written by the client. With none, Node knows no address,
// and Go keeps that so that both write the same rows.
func (l *Log) ClientIP(r *http.Request) string {
	ctx, cancel := detach(r.Context())
	defer cancel()
	return clientIP(r, l.trustedProxies(ctx, l.db))
}

// ClientAddress is ClientIP for a caller who has read the number of trusted
// proxies.
func ClientAddress(r *http.Request, trusted int) string { return clientIP(r, trusted) }

func clientIP(r *http.Request, trusted int) string {
	if trusted <= 0 {
		return ""
	}
	sent := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	// The gateway passes the peer to Node by the same rule: a peer on this host
	// is a reverse proxy, which already named its client, unless it named none.
	if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		if ip := peer.Addr().Unmap().WithZone(""); !ip.IsLoopback() || len(r.Header.Values("X-Forwarded-For")) == 0 {
			sent += "," + ip.String()
		}
	}
	var hops []string
	for hop := range strings.SplitSeq(sent, ",") {
		if hop = strings.TrimSpace(hop); hop != "" {
			hops = append(hops, hop)
		}
	}
	if len(hops) < trusted {
		return ""
	}
	return hops[len(hops)-trusted]
}
