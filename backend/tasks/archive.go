package tasks

import (
	"cmp"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	day           = 86400
	longestWindow = 730 * day
	mostPerNode   = 5000 // tasks one node is asked for
)

var families = []string{"power", "migration", "ha", "backup", "snapshot", "other"}

var kinds = map[string][]string{
	"power": {"qmstart", "qmstop", "qmshutdown", "qmreboot", "qmreset", "qmsuspend", "qmresume", "qmpause",
		"vzstart", "vzstop", "vzshutdown", "vzreboot", "vzsuspend", "vzresume", "startall", "stopall", "suspendall"},
	"migration": {"qmigrate", "qmmigrate", "vzmigrate", "migrateall", "qmremotemigrate", "vzremotemigrate"},
	"backup":    {"vzdump", "qmrestore", "vzrestore"},
	"snapshot":  {"qmsnapshot", "vzsnapshot", "qmdelsnapshot", "vzdelsnapshot", "qmrollback", "vzrollback"},
}

func family(kind string) string {
	for name, known := range kinds {
		if slices.Contains(known, kind) {
			return name
		}
	}
	if strings.HasPrefix(kind, "ha") {
		return "ha"
	}
	return "other"
}

func (t task) outcome() string {
	switch {
	case t.status == "":
		return "running"
	case t.status == "OK":
		return "ok"
	case strings.Contains(t.status, "WARNINGS"):
		return "warning"
	}
	return "error"
}

// archiveQuery is what is asked for. A bad value gives the usual one.
type archiveQuery struct {
	since, until             int64
	families                 []string
	status                   string // "" for all
	connection, node, search string
	vmid                     string
	page, size               int64
}

func readQuery(q url.Values, now int64) archiveQuery {
	number := func(key string, usual int64) int64 {
		if n, ok := parseInt(q.Get(key)); ok {
			return n
		}
		return usual
	}
	a := archiveQuery{families: families, connection: q.Get("connectionId"), node: q.Get("node"), search: strings.ToLower(strings.TrimSpace(q.Get("q"))), page: max(0, number("page", 0)), size: number("pageSize", 50)}
	a.until = min(number("until", now), now)
	if a.since = number("since", a.until-day); a.since >= a.until {
		a.since = a.until - day
	}
	a.since = max(a.since, a.until-longestWindow)
	if q.Has("families") {
		a.families = strings.Split(q.Get("families"), ",")
	}
	if s := q.Get("status"); slices.Contains([]string{"ok", "warning", "error", "running"}, s) {
		a.status = s
	}
	if a.size != 20 && a.size != 100 {
		a.size = 50
	}
	if v := strings.TrimSpace(q.Get("vmid")); v != "" && strings.Trim(v, "0123456789") == "" {
		a.vmid = v
	}
	return a
}

type archived struct {
	ID             string     `json:"id"`
	Start          web.Time   `json:"ts"`
	End            *web.Time  `json:"endTs"`
	Type           string     `json:"type"`
	Family         string     `json:"family"`
	Entity         *string    `json:"entity"`
	VMID           *string    `json:"vmid"`
	GuestName      *string    `json:"guestName"`
	GuestType      *string    `json:"guestType"`
	GuestStatus    *string    `json:"guestStatus"`
	Node           string     `json:"node"`
	NodeStatus     *string    `json:"nodeStatus"`
	User           string     `json:"user"`
	Status         string     `json:"status"`
	Class          string     `json:"statusClass"`
	Seconds        int64      `json:"durationSec"`
	Duration       string     `json:"duration"`
	Connection     string     `json:"connectionId"`
	ConnectionName string     `json:"connectionName"`
	By             *initiator `json:"initiatedBy,omitempty"`
}

func (t task) archived(conn fleet.Connection, guest fleet.Row, nodeStatus string) archived {
	took, vmid := max(0, cmp.Or(t.end, time.Now().Unix())-t.start), t.vmid()
	a := archived{
		ID: t.upid, Start: at(t.start), End: t.ended(), Type: t.kind, Family: family(t.kind), Entity: optional(t.id), VMID: optional(vmid),
		GuestName: optional(fleet.Text(guest["name"])), GuestStatus: optional(fleet.Text(guest["status"])), Node: t.node, NodeStatus: optional(nodeStatus), User: t.user,
		Status: cmp.Or(t.status, "running"), Class: t.outcome(), Seconds: took, Duration: duration(took), Connection: conn.ID, ConnectionName: conn.Name,
	}
	kind := fleet.Text(guest["type"])
	if kind != "qemu" && kind != "lxc" && vmid != "" {
		kind = guestType(t.kind)
	}
	a.GuestType = optional(kind)
	return a
}

// guestType is the type of guest a kind of task is about, or "" for either.
func guestType(kind string) string {
	switch {
	case strings.HasPrefix(kind, "qm"):
		return "qemu"
	case strings.HasPrefix(kind, "vz") && kind != "vzdump":
		return "lxc"
	}
	return ""
}

func (q archiveQuery) wants(a archived, hideNode bool) bool {
	if !slices.Contains(q.families, a.Family) {
		return false
	}
	texts := []*string{&a.Type, a.Entity, a.GuestName, &a.User, &a.Status, &a.ConnectionName}
	if !hideNode {
		texts = append(texts, &a.Node)
	}
	return q.search == "" || slices.ContainsFunc(texts, func(s *string) bool { return s != nil && strings.Contains(strings.ToLower(*s), q.search) })
}

type nodeState struct {
	Connection string `json:"connectionId"`
	Node       string `json:"node"`
	Status     string `json:"status"`
}

type silent struct {
	Connection string `json:"connectionName"`
	Node       string `json:"node"` // "" for the whole cluster
}

// history is what one cluster still knows.
type history struct {
	tasks  []archived
	nodes  []nodeState
	silent []silent
	cut    bool
}

func (w watcher) readArchive(conn fleet.Connection, q archiveQuery) (h history) {
	ctx := w.Context()
	open, err := fleet.Open(ctx, w.Kit, conn.ID)
	var (
		nodes []fleet.Row
		known guests
	)
	if err == nil {
		var both sync.WaitGroup
		both.Go(func() { known = w.guests(ctx, open) })
		nodes, err = fleet.Rows(ctx, w.Kit, open, "/nodes")
		both.Wait()
	}
	if err != nil {
		w.Log.Warn("cannot read the task archive of a cluster", "connection", conn.ID, "error", err)
		h.silent = []silent{{conn.Name, ""}}
		h.tasks, h.cut = w.copied(conn, q, nil, nil, nil)
		return h
	}
	var hosting tenant.Set
	if w.scope.ByGuest() {
		rows := make([]fleet.Row, 0, len(known))
		for _, g := range known {
			rows = append(rows, g)
		}
		hosting = fleet.Hosting(w.grants, view, conn.ID, rows)
	}
	shown, every := w.scope.Nodes(conn.ID, hosting)

	status := map[string]string{}
	for _, n := range nodes {
		name := fleet.Text(n["node"])
		if name == "" || w.masked && !w.mask.On(conn.ID).Nodes.Has(name) {
			continue
		}
		status[name] = cmp.Or(fleet.Text(n["status"]), "unknown")
		if w.seesNode(conn.ID, name) || hosting.Has(name) {
			h.nodes = append(h.nodes, nodeState{conn.ID, name, status[name]})
		}
	}
	params := url.Values{"source": {"all"}, "since": {fmt.Sprint(q.since)}, "until": {fmt.Sprint(q.until)}, "limit": {fmt.Sprint(mostPerNode)}}
	if q.vmid != "" {
		params.Set("vmid", q.vmid)
	}
	var asked []string
	for name := range status {
		if q.node == "" || q.node == name {
			asked = append(asked, name)
		}
	}
	slices.Sort(asked)
	read, failed := make([][]task, len(asked)), make([]bool, len(asked))
	fleet.Each(asked, func(i int, name string) {
		if failed[i] = status[name] != "online" && status[name] != "unknown"; failed[i] {
			return
		}
		data, err := w.Proxmox.PVE(ctx, open, proxmox.Request{Path: "/nodes/" + proxmox.Escape(name) + "/tasks?" + params.Encode(), Timeout: 20 * time.Second})
		if failed[i] = err != nil; failed[i] {
			w.Log.Warn("cannot read the task archive of a node", "connection", conn.ID, "node", name, "error", err)
		}
		read[i] = readTasks(fleet.Objects(data))
	})
	for i, name := range asked {
		if failed[i] && (every || shown.Has(name)) {
			h.silent = append(h.silent, silent{conn.Name, name}) // or the history would look shorter than it is
		}
		h.cut = h.cut || len(read[i]) >= mostPerNode
		for _, t := range read[i] {
			if !w.sees(conn.ID, t, known) {
				continue
			}
			// A tenant that may not know its hosts cannot find out by searching.
			if a := t.archived(conn, known[t.vmid()], status[t.node]); q.wants(a, w.masked) {
				h.tasks = append(h.tasks, a)
			}
		}
	}
	more, cut := w.copied(conn, q, known, status, h.tasks)
	h.tasks, h.cut = append(h.tasks, more...), h.cut || cut
	return h
}

// copied lists what the own copy has on top of what the nodes remember. A
// tenant with a virtual datacenter gets nothing of it: the number of a guest
// may have belonged to somebody else then.
func (w watcher) copied(conn fleet.Connection, q archiveQuery, known guests, status map[string]string, have []archived) (out []archived, cut bool) {
	if w.masked {
		return nil, false
	}
	stored, err := readLog(w.Context(), w.DB, conn.ID, q)
	if err != nil {
		w.Log.Error("cannot read the copy of the tasks", "connection", conn.ID, "error", err)
		return nil, true
	}
	there := map[string]bool{}
	for _, a := range have {
		there[a.ID] = true
	}
	for _, t := range stored {
		if there[t.upid] || q.vmid != "" && t.vmid() != q.vmid || !w.sees(conn.ID, t, known) {
			continue
		}
		if a := t.archived(conn, known[t.vmid()], status[t.node]); q.wants(a, false) {
			out = append(out, a)
		}
	}
	return out, len(stored) >= mostStored
}

// archive lists the tasks each node remembers, and those of the own copy, see
// docs/task-history.md. Node asks the orchestrator for its copy.
func archive(c *api.Call) error {
	w, err := newWatcher(c)
	if err != nil {
		return err
	}
	q := readQuery(c.R.URL.Query(), time.Now().Unix())
	conns, err := w.connections()
	if err != nil {
		return err
	}
	var targets []fleet.Connection
	for _, conn := range conns {
		if q.connection == "" || q.connection == conn.ID {
			targets = append(targets, conn)
		}
	}
	read := make([]history, len(targets))
	fleet.Each(targets, func(i int, conn fleet.Connection) { read[i] = w.readArchive(conn, q) })

	all, nodes, unavailable, cut := []archived{}, []nodeState{}, []silent{}, false
	for _, h := range read {
		all, nodes, unavailable, cut = append(all, h.tasks...), append(nodes, h.nodes...), append(unavailable, h.silent...), cut || h.cut
	}
	slices.SortStableFunc(all, func(a, b archived) int {
		return cmp.Or(b.Start.Compare(a.Start.Time), loose.Compare(a.Connection, b.Connection), loose.Compare(a.ID, b.ID))
	})
	// Two connections may lead to the same cluster.
	seen, summary := map[string]bool{}, map[string]int{"total": 0, "ok": 0, "warning": 0, "error": 0, "running": 0}
	all = slices.DeleteFunc(all, func(a archived) bool {
		again := seen[a.ID]
		seen[a.ID] = true
		if !again {
			summary["total"]++
			summary[a.Class]++
		}
		return again || q.status != "" && a.Class != q.status
	})
	total := int64(len(all))
	page := min(q.page, max(0, (total+q.size-1)/q.size-1))
	rows := all[min(page*q.size, total):min((page+1)*q.size, total)]
	if len(rows) > 0 {
		upids := make([]string, len(rows))
		for i, r := range rows {
			upids[i] = r.ID
		}
		by := w.initiators(upids, rows[len(rows)-1].Start.Time)
		for i, r := range rows {
			if who, ok := by[r.ID]; ok {
				rows[i].By = &who
			}
		}
	}
	hide, err := w.hiddenHosts()
	if err != nil {
		return err
	}
	for i := range rows {
		rows[i].Status = proxmox.HideHosts(rows[i].Status, hide)
	}

	slices.SortStableFunc(nodes, func(a, b nodeState) int { return loose.Compare(a.Node, b.Node) })
	slices.SortStableFunc(unavailable, func(a, b silent) int {
		return cmp.Or(loose.Compare(a.Connection, b.Connection), loose.Compare(a.Node, b.Node))
	})
	named := make([]map[string]string, len(conns))
	slices.SortStableFunc(conns, func(a, b fleet.Connection) int { return loose.Compare(a.Name, b.Name) })
	for i, conn := range conns {
		named[i] = map[string]string{"id": conn.ID, "name": conn.Name}
	}
	return c.JSON(http.StatusOK, map[string]any{"data": rows, "meta": map[string]any{
		"total": total, "page": page, "pageSize": q.size, "since": q.since, "until": q.until, "truncated": cut, "history": len(targets) == 0, // nothing was asked for, so nothing is missing
		"summary": summary, "unavailable": unavailable, "connections": named, "nodes": nodes,
	}})
}
