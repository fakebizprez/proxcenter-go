package inventory

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Server is a copy of one backup server. Nothing in it changes.
type Server struct {
	online  bool
	uptime  any
	stores  []Datastore
	version *part[string] // costs a call, and not everyone shows it
}

// Datastore is a datastore with the number of its backups.
type Datastore struct {
	Name      string  `json:"name"`
	Path      *string `json:"path,omitempty"`
	Comment   *string `json:"comment,omitempty"`
	Total     float64 `json:"total"`
	Used      float64 `json:"used"`
	Available float64 `json:"available"`
	Percent   float64 `json:"usagePercent"`
	Backups   int     `json:"backupCount"`
	VMs       int     `json:"vmCount"`
	CTs       int     `json:"ctCount"`
	Hosts     int     `json:"hostCount"`
}

// count adds snapshots.
func (d *Datastore) count(snapshots []Row) {
	d.Backups += len(snapshots)
	for _, s := range snapshots {
		switch s["backup-type"] {
		case "vm":
			d.VMs++
		case "ct":
			d.CTs++
		case "host":
			d.Hosts++
		}
	}
}

// ServerView is a backup server as a caller sees it.
type ServerView struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Type       string      `json:"type"`
	Status     string      `json:"status"`
	Version    string      `json:"version,omitempty"`
	Uptime     any         `json:"uptime,omitempty"`
	Datastores []Datastore `json:"datastores"`
	Stats      serverStats `json:"stats"`
}

type serverStats struct {
	Size       float64 `json:"totalSize"`
	Used       float64 `json:"totalUsed"`
	Datastores int     `json:"datastoreCount"`
	Backups    int     `json:"backupCount"`
}

// Server returns the copy of a backup server, and whether it was there. ok is
// false when it is not and the caller does not wait.
func (i *Inventory) Server(ctx context.Context, s Source, how mode, version bool) (b *Server, cached, ok bool) {
	conn, err := i.Loader.PBSUnchecked(ctx, s.ID)
	if err != nil {
		i.Log.Error("cannot open a connection", "connection", s.ID, "error", err)
		return &Server{version: known("")}, false, true
	}
	b, cached, ok = copyOf(i, i.servers, conn, freshFor, usedFor).get(ctx, how, func(ctx context.Context) (*Server, error) { return i.readServer(ctx, conn, version), nil })
	if !ok {
		return nil, false, false
	}
	if version {
		b.version.need(ctx, how, func(ctx context.Context) string { return i.readVersion(ctx, conn) })
	}
	return b, cached, true
}

func (i *Inventory) askServer(ctx context.Context, conn proxmox.Connection, r proxmox.Request) (json.RawMessage, error) {
	data, err := i.Proxmox.PBS(ctx, conn, r)
	if err != nil {
		i.Log.Warn("a part of the inventory is missing", "connection", conn.ID, "path", r.Path, "error", err)
	}
	return data, err
}

func object(data json.RawMessage) Row {
	var row Row
	_ = json.Unmarshal(data, &row)
	return row
}

func (i *Inventory) readVersion(ctx context.Context, conn proxmox.Connection) string {
	data, _ := i.askServer(ctx, conn, proxmox.Request{Path: "/version"})
	return fleet.Text(object(data)["version"])
}

func (i *Inventory) readServer(ctx context.Context, conn proxmox.Connection, version bool) *Server {
	b := &Server{version: &part[string]{}}
	var (
		work   sync.WaitGroup
		status Row
		stores []Row
	)
	work.Go(func() {
		data, _ := i.askServer(ctx, conn, proxmox.Request{Path: "/status"})
		var any any
		_ = json.Unmarshal(data, &any)
		b.online = loose.Truthy(any)
		status, _ = any.(Row)
	})
	work.Go(func() {
		data, _ := i.askServer(ctx, conn, proxmox.Request{Path: "/admin/datastore"})
		stores = fleet.Objects(data)
	})
	if version {
		work.Go(func() {
			b.version.need(ctx, normal, func(ctx context.Context) string { return i.readVersion(ctx, conn) })
		})
	}
	work.Wait()
	if loose.Truthy(status["uptime"]) {
		b.uptime = status["uptime"]
	}
	b.stores = make([]Datastore, len(stores))
	fleet.Each(stores, func(at int, s Row) { b.stores[at] = i.readDatastore(ctx, conn, s) })
	return b
}

func storeName(s Row) string {
	if name := fleet.Text(s["store"]); name != "" {
		return name
	}
	return fleet.Text(s["name"])
}

func (i *Inventory) readDatastore(ctx context.Context, conn proxmox.Connection, s Row) Datastore {
	d := Datastore{Name: storeName(s)}
	if d.Name == "" {
		d.Name = "unknown"
		return d
	}
	path, comment := fleet.Text(s["path"]), fleet.Text(s["comment"])
	d.Path, d.Comment = &path, &comment
	var both sync.WaitGroup
	at := "/admin/datastore/" + proxmox.Escape(d.Name)
	both.Go(func() {
		data, _ := i.askServer(ctx, conn, proxmox.Request{Path: at + "/status"})
		use := object(data)
		d.Total, d.Used, d.Available = fleet.Number(use["total"]), fleet.Number(use["used"]), fleet.Number(use["avail"])
	})
	var snapshots []Row
	both.Go(func() {
		data, _ := i.askServer(ctx, conn, proxmox.Request{Path: at + "/snapshots"})
		snapshots = fleet.Objects(data)
	})
	both.Wait()
	if d.Available == 0 {
		d.Available = d.Total - d.Used
	}
	if d.Total > 0 {
		d.Percent = loose.Round(d.Used/d.Total*100, 0)
	}
	d.count(snapshots)
	return d
}

func (b *Server) view(s Source, version string) ServerView {
	v := ServerView{ID: s.ID, Name: s.Name, Type: "pbs", Status: "offline", Version: version, Uptime: b.uptime, Datastores: append([]Datastore{}, b.stores...)}
	if b.online {
		v.Status = "online"
	}
	v.sum()
	return v
}

func (v *ServerView) sum() {
	v.Stats = serverStats{Datastores: len(v.Datastores)}
	for _, d := range v.Datastores {
		v.Stats.Size += d.Total
		v.Stats.Used += d.Used
		v.Stats.Backups += d.Backups
	}
}

// narrow leaves the namespaces of a virtual datacenter, and counts only what is
// in them. How full a datastore is would tell about other tenants, so that is
// left out. ok is false when nothing is left.
func (i *Inventory) narrow(ctx context.Context, v ServerView, allowed []tenant.Namespace) (_ ServerView, ok bool) {
	conn, err := i.Loader.PBSUnchecked(ctx, v.ID)
	if err != nil {
		i.Log.Error("cannot open a connection", "connection", v.ID, "error", err)
		return v, false
	}
	left := []Datastore{}
	for _, d := range v.Datastores {
		if !slices.ContainsFunc(allowed, func(n tenant.Namespace) bool { return n.Datastore == d.Name }) {
			continue
		}
		mine := Datastore{Name: d.Name, Path: d.Path, Comment: d.Comment}
		for _, n := range allowed {
			if n.Datastore == d.Name {
				mine.count(i.snapshots(ctx, conn, n))
			}
		}
		left = append(left, mine)
	}
	v.Datastores = left
	v.sum()
	return v, len(left) > 0
}

func (i *Inventory) snapshots(ctx context.Context, conn proxmox.Connection, n tenant.Namespace) []Row {
	data, _ := i.askServer(ctx, conn, proxmox.Request{Path: "/admin/datastore/" + proxmox.Escape(n.Datastore) + "/snapshots?ns=" + url.QueryEscape(n.Namespace) + "&max-depth=0", Slow: true})
	return fleet.Objects(data)
}
