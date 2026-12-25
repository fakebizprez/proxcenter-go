package netguard

import (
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
	if c.Caller.Kind == principal.Session && c.Caller.Tenant == authz.DefaultTenant && c.Can("connection.manage", authz.Connection(p.Connection)) == nil {
		out["connectionId"], out["waiting"], out["unread"], out["digest"] = p.Connection, p.Look.Waiting, p.Look.Unread, p.Look.Digest
	}
	return http.StatusConflict, out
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
}

// PausedSince says when a change was refused first, and is zero while changes
// are not paused.
func (g *Guard) PausedSince(conn proxmox.Connection) time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.paused[conn.ID]
}
