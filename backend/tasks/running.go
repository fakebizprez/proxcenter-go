package tasks

import (
	"cmp"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

var labels = map[string]string{
	"qmstart": "Start VM", "qmstop": "Stop VM", "qmshutdown": "Shutdown VM", "qmreboot": "Reboot VM", "qmsuspend": "Suspend VM", "qmresume": "Resume VM", "qmclone": "Clone VM", "qmcreate": "Create VM",
	"qmdestroy": "Destroy VM", "qmmigrate": "Migrate VM", "qmigrate": "Migrate VM", "qmrollback": "Rollback VM", "qmsnapshot": "Snapshot VM", "qmdelsnapshot": "Delete Snapshot", "qmreset": "Reset VM",
	"qmconfig": "Configure VM", "resize": "Resize Disk",
	"vzstart": "Start LXC", "vzstop": "Stop LXC", "vzshutdown": "Shutdown LXC", "vzreboot": "Reboot LXC", "vzsuspend": "Suspend LXC", "vzresume": "Resume LXC", "vzcreate": "Create LXC", "vzdestroy": "Destroy LXC",
	"vzmigrate": "Migrate LXC", "vzclone": "Clone LXC", "vzsnapshot": "Snapshot LXC", "vzrollback": "Rollback LXC",
	"vzdump": "Backup", "qmbackup": "Backup VM", "vzbackup": "Backup LXC",
	"vncproxy": "VNC Console", "spiceproxy": "SPICE Console", "vncshell": "Shell Console", "spiceshell": "SPICE Shell", "termproxy": "Shell Console",
	"startall": "Start All", "stopall": "Stop All", "migrateall": "Migrate All", "aptupdate": "APT Update", "imgcopy": "Image Copy", "download": "Download", "ociregistrypull": "OCI Image Pull",
	"srvreload": "Reload Service", "srvrestart": "Restart Service", "cephcreateosd": "Create Ceph OSD", "cephdestroyosd": "Destroy Ceph OSD", "ha-manager": "HA Manager", "hamigrate": "HA Migrate",
}

// icons go by a word in the kind of the task. The first that fits counts.
var icons = []struct{ words, icon string }{
	{"start resume", "ri-play-circle-line"}, {"stop shutdown", "ri-stop-circle-line"}, {"reboot", "ri-restart-line"}, {"clone", "ri-file-copy-line"}, {"create", "ri-add-circle-line"},
	{"destroy", "ri-delete-bin-line"}, {"migrate", "ri-swap-box-line"}, {"snapshot", "ri-camera-line"}, {"backup dump", "ri-download-cloud-line"}, {"vnc spice", "ri-terminal-box-line"},
	{"download", "ri-download-line"}, {"apt update", "ri-refresh-line"},
}

func icon(kind string) string {
	for _, i := range icons {
		if slices.ContainsFunc(strings.Fields(i.words), func(word string) bool { return strings.Contains(kind, word) }) {
			return i.icon
		}
	}
	return "ri-loader-4-line"
}

type runningTask struct {
	ID             string   `json:"id"`
	Start          web.Time `json:"startTime"`
	Type           string   `json:"type"`
	Label          string   `json:"typeLabel"`
	Icon           string   `json:"icon"`
	Entity         *string  `json:"entity"`
	Node           string   `json:"node"`
	User           string   `json:"user"`
	Seconds        int64    `json:"durationSec"`
	Connection     string   `json:"connectionId"`
	ConnectionName string   `json:"connectionName"`
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func running(c *api.Call) error {
	w, err := newWatcher(c)
	if err != nil {
		return err
	}
	conns, err := w.connections()
	if err != nil {
		return err
	}
	read, unread := make([][]runningTask, len(conns)), make([][]silent, len(conns))
	fleet.Each(conns, func(i int, conn fleet.Connection) {
		open, err := fleet.Open(c.Context(), c.Kit, conn.ID)
		if err != nil {
			c.Log.Warn("cannot list the tasks of a cluster", "connection", conn.ID, "error", err)
			unread[i] = w.missing(conn, []string{""})
			return
		}
		all, nodes := w.clusterTasks(open)
		all = slices.DeleteFunc(all, func(t task) bool { return t.end != 0 || t.status != "" })
		var known guests
		if len(all) > 0 && w.needsGuests() {
			told := false
			if known, told = w.guests(c.Context(), open); !told {
				nodes = []string{""}
			}
		}
		unread[i] = w.missing(conn, nodes)
		for _, t := range all {
			if !w.sees(conn.ID, t, known) {
				continue
			}
			read[i] = append(read[i], runningTask{
				ID: t.upid, Start: web.Time{Time: time.Unix(t.start, 0)}, Type: t.kind, Label: cmp.Or(labels[t.kind], t.kind), Icon: icon(t.kind), Entity: optional(t.id), Node: t.node, User: t.user,
				Seconds: time.Now().Unix() - t.start, Connection: conn.ID, ConnectionName: conn.Name,
			})
		}
	})
	out := append([]runningTask{}, slices.Concat(read...)...)
	slices.SortStableFunc(out, func(a, b runningTask) int { return b.Start.Compare(a.Start.Time) })
	answer := map[string]any{"data": out, "count": len(out)}
	if meta := withMissing(map[string]any{}, unread...); len(meta) > 0 {
		answer["meta"] = meta
	}
	return c.JSON(http.StatusOK, answer)
}
