package guests

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// row is one guest of the list.
type row struct {
	ID         string   `json:"id"`
	Conn       string   `json:"connId"`
	ConnName   string   `json:"connectionName"`
	Scope      string   `json:"scope"` // "cluster" or "standalone"
	Type       string   `json:"type"`
	Node       string   `json:"node"`
	Host       string   `json:"host"`
	VMID       string   `json:"vmid"`
	Name       string   `json:"name"`
	Status     string   `json:"status"`
	CPUUse     float64  `json:"cpu"`
	MemoryUse  float64  `json:"ram"`
	Used       float64  `json:"ramUsed"`
	Most       float64  `json:"ramMax"`
	MostAgain  float64  `json:"maxmem"`
	MaxDisk    float64  `json:"maxdisk"`
	UsedText   string   `json:"ramUsedFormatted"`
	MostText   string   `json:"ramMaxFormatted"`
	Gigabytes  float64  `json:"diskGb"`
	UptimeText string   `json:"uptime"`
	Uptime     float64  `json:"uptimeSeconds"`
	Template   bool     `json:"template"`
	Tags       []string `json:"tags"`
	Pool       *string  `json:"pool"`
	NetID      any      `json:"netvmid,omitempty"`
	Lock       any      `json:"lock,omitempty"`
	IP         any      `json:"ip"` // another route fills it in
	IPs        []string `json:"ips"`
	Stale      []string `json:"staleIps"`
	facts
	*probe
}

type probe struct {
	Responds bool    `json:"agentResponding"`
	System   *string `json:"agentOsName"`
	Version  *string `json:"agentVersion"`
}

func (r *row) guest() guest { return guest{r.Conn, r.Type, r.Node, r.VMID} }

// guestOf reads a line of /cluster/resources.
func guestOf(connection string, r object) guest {
	return guest{connection, loose.Text(r["type"]), loose.Text(r["node"]), loose.Text(r["vmid"])}
}

func rowOf(connection, name, scope string, r object) *row {
	g := guestOf(connection, r)
	used, most := number(r["mem"]), number(r["maxmem"])
	out := &row{
		ID: connection + ":" + g.kind + ":" + g.node + ":" + g.vmid, Conn: connection, ConnName: name, Scope: scope,
		Type: g.kind, Node: g.node, Host: cmp.Or(g.node, "-"), VMID: g.vmid,
		Name: cmp.Or(loose.Text(r["name"]), g.kind+"/"+g.vmid), Status: cmp.Or(loose.Text(r["status"]), "unknown"),
		CPUUse: loose.Round(number(r["cpu"])*100, 1), Used: used, Most: most, MostAgain: most, MaxDisk: number(r["maxdisk"]),
		UsedText: bytesText(used), MostText: bytesText(most), Uptime: number(r["uptime"]), UptimeText: uptime(number(r["uptime"])),
		Template: r["template"] == 1.0, Tags: []string{}, NetID: r["netvmid"],
	}
	if most != 0 {
		out.MemoryUse = loose.Round(used/most*100, 1)
	}
	for _, tag := range strings.Split(loose.Text(r["tags"]), ";") {
		if tag != "" {
			out.Tags = append(out.Tags, tag)
		}
	}
	if pool := loose.Text(r["pool"]); pool != "" {
		out.Pool = &pool
	}
	if loose.Truthy(r["lock"]) {
		out.Lock = r["lock"]
	}
	return out
}

// bytesText writes a size as "1.5 GiB".
func bytesText(n float64) string {
	if n <= 0 {
		return "0 B"
	}
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
	power := min(max(int(math.Log(n)/math.Log(1024)), 0), len(units)-1)
	text := twoDecimals(n / math.Pow(1024, float64(power)))
	return strings.TrimRight(strings.TrimRight(text, "0"), ".") + " " + units[power]
}

// twoDecimals writes a number as toFixed(2) does. A half goes up, while
// FormatFloat rounds it to even.
func twoDecimals(n float64) string {
	if x := n * 100; x-math.Floor(x) == 0.5 && math.FMA(n, 100, -x) == 0 {
		n = math.Ceil(x) / 100
	}
	return strconv.FormatFloat(n, 'f', 2, 64)
}

func uptime(seconds float64) string {
	s := int(seconds)
	d, h, m := s/86400, s%86400/3600, s%3600/60
	switch {
	case s <= 0:
		return "0s"
	case d > 0:
		return strconv.Itoa(d) + "d " + strconv.Itoa(h) + "h"
	case h > 0:
		return strconv.Itoa(h) + "h " + strconv.Itoa(m) + "m"
	}
	return strconv.Itoa(m) + "m"
}

type source struct{ ID, Name string }

// question is what the query of the list asks for.
type question struct {
	vmids      []string // all when empty
	refresh    string   // "1" for everything, "list" without the configurations
	agents     bool
	agentUntil time.Time // no agent is asked later
}

// show answers GET vms: the guests of all clusters the caller may see.
func (i *inventory) show(c *api.Call) error {
	if _, err := c.Scope("vm.view"); err != nil {
		return err
	}
	query := c.R.URL.Query()
	q := question{refresh: query.Get("refresh"), agents: query.Get("include") == "agent", agentUntil: time.Now().Add(waitConfigs)}
	for _, id := range strings.Split(query.Get("vmids"), ",") {
		if id = strings.TrimSpace(id); id != "" {
			q.vmids = append(q.vmids, id)
		}
	}
	// A user may look at one of the vDCs of the tenant. A token cannot choose.
	isToken, chosen := c.Caller.Kind == principal.Token, ""
	if !isToken {
		chosen = tenant.Chosen(c.R)
	}
	infra, err := c.Tenants.CallerInfra(c.Context(), c.TenantCaller(), chosen)
	if err != nil {
		return err
	}
	from, err := sources(c, infra)
	if err != nil {
		return err
	}
	if len(from) == 0 {
		return c.JSON(http.StatusOK, body(map[string]any{
			"vms": []any{}, "stats": map[string]int{"total": 0, "running": 0, "stopped": 0, "paused": 0}, "cached_at": nil, "partial": false,
		}))
	}
	if only := query.Get("connId"); only != "" && only != "*" {
		from = slices.DeleteFunc(from, func(s source) bool { return s.ID != only })
	}

	parts, _ := all(from, func(s source) (part, error) {
		p, err := i.read(c, s, q)
		if err != nil {
			c.Log.Error("cannot list the guests of a connection", "connection", s.ID, "error", err)
			p.partial = true
		}
		return p, nil
	})
	grants, err := c.Grants()
	if err != nil {
		return err
	}
	scope, masked := infra.Mask()
	rows, partial, first, oldest := []*row{}, false, false, time.Time{}
	for _, p := range parts {
		partial, first = partial || p.partial, first || p.first
		if !p.oldest.IsZero() && (oldest.IsZero() || p.oldest.Before(oldest)) {
			oldest = p.oldest
		}
		for _, r := range p.rows {
			pool := ""
			if r.Pool != nil {
				pool = *r.Pool
			}
			if masked && (pool == "" || !scope.On(r.Conn).Pools.Has(pool)) {
				continue
			}
			if isToken || tenant.CanGuest(grants, "vm.view", r.Conn, r.Node, object{"type": r.Type, "vmid": r.VMID, "tags": r.Tags, "pool": pool}) {
				rows = append(rows, r)
			}
		}
	}
	slices.SortStableFunc(rows, func(a, b *row) int { return cmp.Compare(number(a.VMID), number(b.VMID)) })
	stats := map[string]int{"total": len(rows), "running": 0, "stopped": 0, "paused": 0, "templates": 0, "qemu": 0, "lxc": 0}
	for _, r := range rows {
		for _, name := range []string{r.Status, r.Type} {
			if _, counted := stats[name]; counted && name != "total" && name != "templates" {
				stats[name]++
			}
		}
		if r.Template {
			stats["templates"]++
		}
	}
	answer := map[string]any{"vms": rows, "stats": stats, "ipIndexWarming": first, "partial": partial, "cached_at": nil}
	if !oldest.IsZero() {
		answer["cached_at"] = web.Time{Time: oldest}
	}
	return c.JSON(http.StatusOK, body(answer))
}

// sources returns the clusters the caller may see, newest first.
func sources(c *api.Call, infra tenant.Infra) ([]source, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT id, name FROM "Connection" WHERE type = 'pve' ORDER BY "createdAt" DESC`)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[source])
	if err != nil {
		return nil, err
	}
	ids, every := infra.Connections()
	return slices.DeleteFunc(found, func(s source) bool {
		return !every && !ids.Has(s.ID) || c.Caller.Kind == principal.Token && !c.Caller.Connections.Has(s.ID)
	}), nil
}

// part is what one cluster adds to the list.
type part struct {
	rows           []*row
	partial, first bool
	oldest         time.Time
}

func (i *inventory) read(c *api.Call, s source, q question) (p part, err error) {
	ctx := c.Context()
	// The server reads the cluster for everyone. What the caller sees is decided
	// with the result.
	conn, err := c.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), s.ID)
	if err != nil {
		return p, err
	}
	known := i.of(conn)
	forced := (q.refresh == "1" || q.refresh == "list") && known.mayForce()
	l, err := known.list(ctx, c.Proxmox, conn, forced)
	if err != nil {
		return p, err
	}
	var online map[string]bool
	if l.nodesOK {
		online = map[string]bool{}
		for _, n := range l.nodes {
			if n["status"] == "online" {
				online[loose.Text(n["node"])] = true
			}
		}
	}
	scope := "standalone"
	if len(l.nodes) > 1 {
		scope = "cluster"
	}
	p.rows, p.oldest = []*row{}, l.at
	for _, r := range l.guests {
		if len(q.vmids) == 0 || slices.Contains(q.vmids, loose.Text(r["vmid"])) {
			p.rows = append(p.rows, rowOf(s.ID, s.Name, scope, r))
		}
	}
	known.readConfigs(ctx, c.Proxmox, conn, p.rows, online, forced && q.refresh == "1")
	p.partial = known.addConfigs(p.rows, &p.oldest) || !l.guestsOK
	for _, r := range p.rows {
		size := r.MaxDisk
		if r.Disks != nil {
			size = max(size, *r.Disks)
		}
		r.Gigabytes = loose.Round(size/(1<<30), 1)
	}
	if q.agents {
		_, _ = all(p.rows, func(r *row) (struct{}, error) {
			r.probe = i.probe(ctx, c.Proxmox, conn, r, q.agentUntil)
			return struct{}{}, nil
		})
	}
	p.first = known.addAddresses(ctx, c.Proxmox, conn, p.rows, l.guestsOK && len(q.vmids) == 0)
	return p, nil
}

// probe asks whether the agent of a guest answers, and what system runs there.
// It is nil when no time was left to ask.
func (i *inventory) probe(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, r *row, until time.Time) *probe {
	if r.Type != "qemu" || r.Status != "running" || !r.Agent {
		return &probe{}
	}
	g := r.guest()
	slot := "read " + g.conn
	node, err := i.agents.slots.take(ctx, slot+"/"+g.node, readsPerNode, time.Time{})
	if err != nil {
		return nil
	}
	defer node()
	whole, err := i.agents.slots.take(ctx, slot, readsAtOnce, time.Time{})
	if err != nil {
		return nil
	}
	defer whole()

	text := func(v any) *string {
		if !loose.Truthy(v) {
			return nil
		}
		s := loose.Text(v)
		return &s
	}
	var about, system struct{ Result object }
	raw, err := i.agents.call(ctx, client, conn, g, "info", true, until)
	if errors.Is(err, errLate) {
		return nil
	}
	if err != nil {
		return &probe{}
	}
	_ = json.Unmarshal(raw, &about)
	p := &probe{Responds: true, Version: text(about.Result["version"])}
	if raw, err = i.agents.call(ctx, client, conn, g, "get-osinfo", false, until); err == nil && json.Unmarshal(raw, &system) == nil {
		p.System = text(either(system.Result["pretty-name"], system.Result["name"]))
	}
	return p
}
