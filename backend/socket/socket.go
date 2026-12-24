// Package socket has what every WebSocket of the server needs: who may open
// one, and that it ends when a right behind it ends. Ported from the shared
// parts of legacy/frontend/ws-proxy.js and ws-console-rights.js.
//
// Intended differences from Node:
//
//   - A socket needs a live session, like any other route. Node trusts whoever
//     knows the one-time id.
//   - Node keeps a socket open while the rights behind it cannot be looked up.
//     Go tries again for a short time and then closes it.
//   - Each socket looks for itself. Node looks for all of them in one call.
package socket

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// MaxFrame is the largest message a browser may send to a console.
const MaxFrame = 1 << 20

// AccessWithdrawn is the close code that tells a page not to open the socket
// again.
const AccessWithdrawn websocket.StatusCode = 4012

// Accept opens the WebSocket that a request of a route asks for. A message
// larger than limit closes it with 1009. Accept returns nil when it has
// answered with a refusal. After it, a route returns no error: there is no way
// left to answer with one.
func Accept(c *api.Call, limit int64) *websocket.Conn {
	if web.ForeignSocket(c.R, c.Getenv("NEXTAUTH_URL"), c.Getenv("APP_URL")) {
		c.Log.Warn("a WebSocket for a page of another site was refused", "origin", c.R.Header.Get("Origin"))
		web.Fail(c.W, http.StatusForbidden, "Cross-origin request refused")
		return nil
	}
	first, _, _ := strings.Cut(c.R.Header.Get("Sec-WebSocket-Protocol"), ",")
	conn, err := websocket.Accept(c.W, c.R, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // the origin is checked above
		Subprotocols:       []string{strings.TrimSpace(first)},
		CompressionMode:    websocket.CompressionDisabled,
	})
	if err != nil {
		return nil // it has answered
	}
	conn.SetReadLimit(limit)
	return conn
}

// Close ends a socket. It cuts a reason that does not fit in a close frame.
func Close(conn *websocket.Conn, code websocket.StatusCode, reason string) {
	const most = 123
	if len(reason) > most {
		reason = reason[:most]
		for !utf8.ValidString(reason) {
			reason = reason[:len(reason)-1]
		}
	}
	_ = conn.Close(code, reason)
}

// Withdrawn is the error of a look at the rights behind a socket when they are
// gone.
type Withdrawn struct{ Cause string }

// Unverified is the cause when nobody could tell whether the rights are still
// there.
const Unverified = "unverified"

var reasons = map[string]string{
	"account_disabled":       "your account was disabled",
	"tenant_changed":         "your tenant changed or was disabled",
	"session_ended":          "your ProxCenter session ended",
	"enrollment_required":    "two-factor enrollment is now required",
	"permission_removed":     "your permission was removed",
	"guest_out_of_scope":     "the guest left your virtual datacenter",
	"namespace_out_of_scope": "the namespace left your projects",
	"pod_access_disabled":    "the pod terminal was turned off",
	"cluster_removed":        "the cluster was removed",
	"connection_removed":     "the Proxmox connection is no longer available to you",
	Unverified:               "your rights could not be checked",
}

// Error is the reason for the close frame, which the page shows to the user.
func (w *Withdrawn) Error() string {
	if text := reasons[w.Cause]; text != "" {
		return "Access withdrawn: " + text
	}
	return "Access withdrawn"
}

// Watch says how often to look at the rights behind a socket.
type Watch struct {
	Every   time.Duration
	Longest time.Duration   // for one look
	Again   []time.Duration // the waits after a look that failed
}

// Usual is for every socket of the server.
var Usual = Watch{Every: time.Minute, Longest: 10 * time.Second, Again: []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second}}

// Look looks once. It returns nil or a *Withdrawn. look returns the same, or
// another error when it cannot tell.
func (w Watch) Look(ctx context.Context, look func(context.Context) error) error {
	for try := 0; ; try++ {
		once, cancel := context.WithTimeout(ctx, w.Longest)
		err := look(once)
		cancel()
		var gone *Withdrawn
		if err == nil || errors.As(err, &gone) {
			return err
		}
		if try == len(w.Again) || !sleep(ctx, w.Again[try]) {
			return &Withdrawn{Unverified}
		}
	}
}

// Until looks again and again. It returns when the rights are gone, with a
// *Withdrawn, or when ctx ends, with nil. Give ctx a deadline to limit how long
// a socket lasts.
func (w Watch) Until(ctx context.Context, look func(context.Context) error) error {
	for sleep(ctx, w.Every) {
		if err := w.Look(ctx, look); err != nil && ctx.Err() == nil {
			return err
		}
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}
