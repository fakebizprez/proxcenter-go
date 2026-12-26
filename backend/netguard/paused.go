package netguard

import (
	"errors"
	"net/http"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Paused refuses a change, because an apply would finish what somebody else has
// begun, or because a node does not say what waits there. Its text is for
// everybody and names nothing.
type Paused struct {
	Look       Look
	Connection string
	Late       bool // the change is made already and waits, only the apply was refused
}

func (p *Paused) Error() string {
	const why = "Network changes are paused on this cluster, because somebody else is changing its network. "
	if p.Late {
		return why + "Your change is written down and waits until the network can be applied. Ask your provider."
	}
	return why + "Nothing was changed. Ask your provider."
}

// Answer adds what waits for a user of the provider who manages the cluster.
func (p *Paused) Answer(c *api.Call) (status int, body any) {
	out := map[string]any{"error": p.Error(), "code": "NETWORK_PAUSED"}
	if p.Late {
		out["code"] = "NETWORK_CHANGE_WAITS"
	}
	if manages(c, p.Connection) {
		out["connectionId"], out["waiting"], out["unread"], out["digest"] = p.Connection, p.Look.Waiting, p.Look.Unread, p.Look.Digest
	}
	return http.StatusConflict, out
}

// manages reports whether the caller is a user of the provider who may apply the
// network of a cluster.
func manages(c *api.Call, connection string) bool {
	return c.Caller.Kind == principal.Session && c.Caller.Tenant == authz.DefaultTenant && c.Can("connection.manage", authz.Connection(connection)) == nil
}

// Unknown refuses a change, because the cluster does not say what waits there. Its
// text is for everybody. What Proxmox said names the networks of others, so
// nothing that unwraps errors finds it.
type Unknown struct {
	Connection string
	Late       bool // as in Paused
	cause      error
}

func (u *Unknown) Error() string {
	const why = "The network of this cluster cannot be changed now, because it does not say whether somebody else is changing it. "
	if u.Late {
		return why + "Your change is written down and waits until the network can be applied. Ask your provider."
	}
	return why + "Nothing was changed. Try again later, or ask your provider."
}

// Answer adds what Proxmox said for a user of the provider who manages the cluster.
func (u *Unknown) Answer(c *api.Call) (status int, body any) {
	status, out := http.StatusServiceUnavailable, map[string]any{"error": u.Error(), "code": "NETWORK_UNKNOWN"}
	if u.Late {
		status, out["code"] = http.StatusConflict, "NETWORK_CHANGE_WAITS"
	}
	if manages(c, u.Connection) {
		out["connectionId"] = u.Connection
		var (
			refusal *proxmox.StatusError
			lost    *proxmox.ConnError
		)
		if errors.As(u.cause, &refusal) || errors.As(u.cause, &lost) {
			out["reason"] = u.cause.Error()
		}
	}
	return status, out
}

// Refused reports whether the guard refused a change or its apply, and not
// Proxmox.
func Refused(err error) bool {
	var (
		paused  *Paused
		unknown *Unknown
	)
	return errors.As(err, &paused) || errors.As(err, &unknown)
}

func (g *Guard) unknown(conn proxmox.Connection, cause error, late bool) *Unknown {
	g.kit.Log.Warn("a cluster does not say what waits, so its network is not changed", "connection", conn.ID, "error", cause)
	return &Unknown{conn.ID, late, cause}
}

// refuse remembers that changes are paused on a cluster.
func (g *Guard) refuse(conn proxmox.Connection, l Look, late bool) *Paused {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, already := g.paused[conn.ID]; !already {
		g.paused[conn.ID] = time.Now().UTC()
	}
	return &Paused{l, conn.ID, late}
}

// calm ends the pause of a cluster, when nothing foreign was found by a look that
// began at a time.
func (g *Guard) calm(conn proxmox.Connection, began time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if since, is := g.paused[conn.ID]; is && since.Before(began) {
		delete(g.paused, conn.ID)
	}
	delete(g.resting, conn.ID)
}

// PausedSince says when a change was refused first, and is zero while changes
// are not paused.
func (g *Guard) PausedSince(conn proxmox.Connection) time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.paused[conn.ID]
}
