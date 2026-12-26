package tasks

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// parseInt reads the number a text starts with, as parseInt does.
func parseInt(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	end := 0
	for end < len(s) && (s[end] >= '0' && s[end] <= '9' || end == 0 && (s[0] == '-' || s[0] == '+')) {
		end++
	}
	n, err := strconv.ParseInt(s[:end], 10, 64)
	return n, err == nil
}

// event is a task or a line of a cluster log. key is the same for both of two
// connections to one cluster.
type event struct {
	key, connection, id string
	at                  time.Time
	runs                bool
	shown               map[string]any
}

// newest keeps the first items, and beyond those the ones in progress: a long
// migration must not leave the list because many short tasks came after it.
func newest[T any](items []T, limit int64, inProgress func(T) bool) []T {
	if limit <= 0 {
		return items
	}
	kept := int64(0)
	return slices.DeleteFunc(items, func(item T) bool {
		if inProgress(item) {
			return false
		}
		kept++
		return kept > limit
	})
}

func duration(seconds int64) string {
	switch {
	case seconds < 60:
		return fmt.Sprintf("%ds", seconds)
	case seconds < 3600:
		return fmt.Sprintf("%dm %ds", seconds/60, seconds%60)
	case seconds < 86400:
		return fmt.Sprintf("%dh %dm", seconds/3600, seconds%3600/60)
	}
	return fmt.Sprintf("%dd %dh", seconds/86400, seconds%86400/3600)
}

func at(second int64) web.Time { return web.Time{Time: time.Unix(second, 0)} }

// ended is when a task ended, or null.
func (t task) ended() *web.Time {
	if t.end == 0 {
		return nil
	}
	end := at(t.end)
	return &end
}

func (t task) event(conn fleet.Connection, name string) event {
	level, status, took := "info", cmp.Or(t.status, "running"), cmp.Or(t.end, time.Now().Unix())-t.start
	switch {
	case t.status == "", t.status == "OK":
	case strings.Contains(t.status, "WARNINGS"):
		level = "warning"
	default:
		level = "error"
	}
	message := t.kind
	if t.id != "" {
		message += " (" + cmp.Or(name, t.id) + ")"
	}
	return event{
		key: "task:" + t.upid, connection: conn.ID, id: t.upid, at: time.Unix(t.start, 0), runs: t.end == 0,
		shown: map[string]any{
			"id": t.upid, "ts": at(t.start), "endTs": t.ended(), "level": level, "category": "task", "type": t.kind, "typeLabel": t.kind, "entity": cmp.Or(t.id, t.node), "entityName": optional(name),
			"node": t.node, "user": t.user, "status": status, "duration": duration(took), "durationSec": took, "message": message + " - " + status, "connectionId": conn.ID, "connectionName": conn.Name, "source": "proxmox-task",
		},
	}
}

func logEvent(conn fleet.Connection, line fleet.Row) event {
	level := "info"
	if priority, ok := loose.Numeric(line["pri"]); ok && priority <= 3 {
		level = "error"
	} else if ok && priority <= 4 {
		level = "warning"
	}
	node, uid, second := fleet.Text(line["node"]), loose.Text(line["uid"]), int64(fleet.Number(line["time"]))
	id := conn.ID + "-log-" + uid
	return event{
		// The number of a line is only its own within one cluster.
		key: fmt.Sprintf("log:%s:%s:%d", node, uid, second), connection: conn.ID, id: id, at: time.Unix(second, 0),
		shown: map[string]any{
			"id": id, "ts": at(second), "level": level, "category": "log", "type": line["tag"], "typeLabel": line["tag"], "entity": node, "node": node, "user": cmp.Or(fleet.Text(line["user"]), "system"),
			"status": nil, "message": line["msg"], "connectionId": conn.ID, "connectionName": conn.Name, "source": "proxmox-log",
		},
	}
}

func events(c *api.Call) error {
	w, err := newWatcher(c)
	if err != nil {
		return err
	}
	query := c.R.URL.Query()
	limit, ok := parseInt(cmp.Or(query.Get("limit"), "100"))
	if !ok {
		limit = 100
	}
	limit = min(limit, 500)
	source := cmp.Or(query.Get("source"), "all")
	withTasks, withLogs := source == "all" || source == "tasks", (source == "all" || source == "logs") && !w.masked

	conns, err := w.connections()
	if err != nil {
		return err
	}
	if len(conns) == 0 {
		return c.JSON(http.StatusOK, map[string]any{"data": []any{}})
	}
	read, unread := make([][]event, len(conns)), make([][]silent, len(conns))
	fleet.Each(conns, func(i int, conn fleet.Connection) {
		open, err := fleet.Open(c.Context(), c.Kit, conn.ID)
		if err != nil {
			c.Log.Warn("cannot list the events of a cluster", "connection", conn.ID, "error", err)
			unread[i] = w.missing(conn, []string{""})
			return
		}
		if withTasks {
			all, nodes := w.clusterTasks(open)
			known, told := w.guests(c.Context(), open)
			if !told {
				nodes = []string{""}
			}
			unread[i] = w.missing(conn, nodes)
			all = slices.DeleteFunc(all, func(t task) bool { return !w.sees(conn.ID, t, known) })
			slices.SortStableFunc(all, func(a, b task) int { return cmp.Compare(b.start, a.start) })
			for _, t := range newest(all, limit, func(t task) bool { return t.end == 0 }) {
				read[i] = append(read[i], t.event(conn, fleet.Text(known[t.id]["name"])))
			}
		}
		if withLogs {
			lines, _ := fleet.Rows(c.Context(), c.Kit, open, fmt.Sprintf("/cluster/log?max=%d", min(limit, 200))) // a node that is alone has none
			for _, line := range lines {
				if w.seesNode(conn.ID, fleet.Text(line["node"])) {
					read[i] = append(read[i], logEvent(conn, line))
				}
			}
		}
	})

	all := slices.Concat(read...)
	slices.SortStableFunc(all, func(a, b event) int {
		return cmp.Or(b.at.Compare(a.at), loose.Compare(a.connection, b.connection), loose.Compare(a.id, b.id))
	})
	seen := map[string]bool{}
	all = slices.DeleteFunc(all, func(e event) bool {
		again := seen[e.key]
		seen[e.key] = true
		return again
	})
	total := len(all)
	all = newest(all, limit, func(e event) bool { return e.runs })

	var started []string
	var oldest time.Time
	for _, e := range all {
		if e.shown["category"] == "task" {
			started = append(started, e.id)
			oldest = e.at // they are sorted
		}
	}
	by := w.initiators(started, oldest)
	hide, err := w.hiddenHosts()
	if err != nil {
		return err
	}
	out := make([]map[string]any, len(all))
	for i, e := range all {
		if who, ok := by[e.id]; ok {
			e.shown["initiatedBy"] = who
		}
		for _, key := range []string{"status", "message"} {
			if text, ok := e.shown[key].(string); ok {
				e.shown[key] = proxmox.HideHosts(text, hide)
			}
		}
		out[i] = e.shown
	}
	return c.JSON(http.StatusOK, map[string]any{"data": out, "meta": withMissing(map[string]any{"total": total, "returned": len(out), "connections": len(conns)}, unread...)})
}

// hiddenHosts are the names of nodes to take out of what Proxmox wrote.
func (w watcher) hiddenHosts() ([]string, error) {
	if !w.masked {
		return nil, nil
	}
	return w.Loader.HiddenHosts(w.Context(), w.Caller.Tenant)
}

type initiator struct {
	Email *string `json:"email"`
	Token *string `json:"apiTokenId"`
}

// initiators finds the users behind tasks, because Proxmox only knows the
// account of the connection. Who did what is for those who may read the audit
// log, so others find only themselves. A tenant finds only its own users.
func (w watcher) initiators(upids []string, oldest time.Time) map[string]initiator {
	if len(upids) == 0 {
		return nil
	}
	f := audit.InitiatorFilter{Tenant: w.Caller.Tenant, AllTenants: w.infra.Kind == tenant.Provider && w.Caller.Tenant == authz.DefaultTenant, Since: oldest.Add(-time.Minute)}
	if w.CanGlobally("admin.audit") != nil {
		f.Only = &audit.Actor{UserID: w.Caller.UserID, TokenID: w.Caller.TokenID}
	}
	found, err := w.Audit.Initiators(w.Context(), upids, f)
	if err != nil {
		w.Log.Warn("cannot find who started the tasks", "error", err)
	}
	out := map[string]initiator{}
	for upid, by := range found {
		out[upid] = initiator{by.Email, by.TokenID}
	}
	return out
}
