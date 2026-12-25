package updates

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/balance"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// ahead is what a run would meet on a node.
type ahead struct {
	Name       string          `json:"name"`
	Online     bool            `json:"online"`
	Version    string          `json:"version"`
	Packages   int             `json:"packages"` // as of the last time the node looked
	Leap       string          `json:"leap"`     // the new main version, which no run installs
	Restart    bool            `json:"restart"`  // it needs one already
	Guests     int             `json:"guests"`   // that run
	Containers int             `json:"containers"`
	Stuck      []balance.Stuck `json:"stuck"`    // guests that cannot leave
	Disks      int             `json:"disks"`    // in Ceph
	Majority   bool            `json:"majority"` // the others keep it
	Problem    string          `json:"problem"`
}

func (r *runner) preview(c *api.Call) error {
	if err := maySee(c); err != nil {
		return err
	}
	conn, err := c.PVE(c.R.URL.Query().Get("connection"))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(c.Context(), time.Minute)
	defer cancel()
	v, err := r.look(ctx, conn)
	if err != nil {
		return err
	}
	problem := ""
	if !v.quorate {
		problem = "The cluster has no majority."
	}
	nodes := make([]ahead, len(v.nodes))
	var work sync.WaitGroup
	for i, n := range v.nodes {
		work.Go(func() { nodes[i] = r.ahead(ctx, conn, v, n) })
	}
	work.Wait()
	if err := c.Context().Err(); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"nodes": nodes, "ha": v.ha, "problem": problem}})
}

func (r *runner) ahead(ctx context.Context, conn proxmox.Connection, v *view, n seen) ahead {
	a := ahead{Name: n.name, Online: n.online, Stuck: []balance.Stuck{}, Majority: v.without(n.name)}
	guests := v.on(n.name)
	a.Guests = len(guests)
	for _, g := range guests {
		if g["type"] == "lxc" {
			a.Containers++
		}
	}
	if !n.online {
		a.Problem = "It is offline."
		return a
	}
	fail := func(text string, err error) {
		r.Log.Warn("cannot look ahead on a node", "connection", conn.ID, "node", n.name, "error", err)
		if a.Problem == "" {
			a.Problem = text
		}
	}
	a.Version = r.version(ctx, conn, n.name)
	if packs, err := get[[]pack](ctx, r, conn, at(n.name, "/apt/update")); err != nil {
		fail("It does not say what there is to update.", err)
	} else {
		a.Packages, a.Leap = len(packs), leap(packs)
	}
	if mine, err := r.inCeph(ctx, conn, v, n.name); err != nil {
		fail("It does not say what it has in Ceph.", err)
	} else {
		a.Disks = len(mine.osds)
	}
	if p, err := r.progress(ctx, conn, n.name); err != nil {
		fail("It cannot be reached over SSH.", err)
	} else {
		a.Restart = p.restart
	}
	if _, stuck, err := balance.Leaving(ctx, r.Kit, conn, n.name); err != nil {
		fail("It is not known whether its guests can leave.", err)
	} else {
		a.Stuck = append(a.Stuck, stuck...)
	}
	return a
}
