package moves

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// restore is what was taken from a guest before its move, and what of it the
// guest shall have on the target.
type restore struct {
	Capture struct {
		HA          *guests.HighAvailability `json:"ha"`
		Replication []guests.Replication     `json:"replication"`
	}
	HA          bool
	Replication bool
	stay        bool // do not put it back when the move fails
	state       string
	target      string
	schedule    string
	rate        *float64
}

// restoreOf reads what a request wants restored. It is nil when the value is
// not in the form that the preparation of a move answers with, as in Node.
func restoreOf(v any) *restore {
	in, _ := v.(map[string]any)
	capture, ok := in["capture"].(map[string]any)
	text := func(o object, key string) string {
		v, there := o[key]
		s, isText := v.(string)
		ok = ok && (!there || isText)
		return s
	}
	number := func(o object, key string) *float64 {
		v, there := o[key]
		n, isNumber := v.(float64)
		if ok = ok && (!there || isNumber); there && isNumber {
			return &n
		}
		return nil
	}
	flag := func(key string, usual bool) bool {
		v, there := in[key]
		on, isFlag := v.(bool)
		ok = ok && (!there || isFlag)
		return on || !there && usual
	}
	if !ok {
		return nil
	}
	r := &restore{HA: flag("restoreHa", false), Replication: flag("restoreReplication", false), stay: !flag("rollbackOnFailure", true),
		state: text(in, "haState"), target: text(in, "replicationTarget"), schedule: text(in, "replicationSchedule"), rate: number(in, "replicationRate")}
	if had := capture["ha"]; had != nil {
		o, isObject := had.(map[string]any)
		r.Capture.HA = &guests.HighAvailability{ID: text(o, "sid"), State: text(o, "state"), Group: text(o, "group"), Comment: text(o, "comment"),
			MaxRestart: number(o, "maxRestart"), MaxRelocate: number(o, "maxRelocate"), Failback: number(o, "failback"), AutoRebalance: number(o, "autoRebalance")}
		ok = ok && isObject && r.Capture.HA.ID != ""
	}
	jobs, isList := capture["replication"].([]any)
	ok = ok && isList
	for _, v := range jobs {
		o, isObject := v.(map[string]any)
		guest, whole := loose.Whole(o["guest"])
		_, isNumber := o["guest"].(float64)
		job := guests.Replication{ID: text(o, "id"), Guest: float64(guest), Target: text(o, "target"), Schedule: text(o, "schedule"), Rate: number(o, "rate"),
			Comment: text(o, "comment"), Disabled: number(o, "disable")}
		_, there := o["target"]
		ok = ok && isObject && whole && isNumber && guest > 0 && job.ID != "" && there
		r.Capture.Replication = append(r.Capture.Replication, job)
	}
	deleted, isList := capture["snapshotsDeleted"].([]any)
	ok = ok && isList && !slices.ContainsFunc(deleted, func(v any) bool { _, isText := v.(string); return !isText })
	if !ok {
		return nil
	}
	return r
}

func resourceID(kind, vmid string) string {
	if kind == "lxc" {
		return "ct:" + vmid
	}
	return "vm:" + vmid
}

// changes reports whether a restore can touch a cluster at all.
func (r *restore) changes() bool {
	return r.Capture.HA != nil || len(r.Capture.Replication) > 0 || r.Replication && r.target != ""
}

// of reports whether everything in it belongs to one guest.
func (r *restore) of(kind, vmid string) bool {
	if r.Capture.HA != nil && r.Capture.HA.ID != resourceID(kind, vmid) {
		return false
	}
	return !slices.ContainsFunc(r.Capture.Replication, func(j guests.Replication) bool {
		number, ok := strings.CutPrefix(j.ID, vmid+"-")
		_, err := strconv.Atoi(number)
		return !ok || err != nil || strconv.FormatFloat(j.Guest, 'f', -1, 64) != vmid
	})
}

func number(f *proxmox.Form, name string, v *float64) {
	if v != nil {
		f.Add(name, strconv.FormatFloat(*v, 'f', -1, 64))
	}
}

func text(f *proxmox.Form, name, v string) {
	if v != "" {
		f.Add(name, v)
	}
}

// addHA puts a guest under high availability with the settings it had.
func addHA(c *api.Call, conn proxmox.Connection, id, state string, had *guests.HighAvailability) error {
	form := proxmox.Form{{"sid", id}}
	if state == "" {
		state = had.State
	}
	text(&form, "state", state)
	text(&form, "comment", had.Comment)
	number(&form, "max_restart", had.MaxRestart)
	number(&form, "max_relocate", had.MaxRelocate)
	number(&form, "failback", had.Failback)
	number(&form, "auto-rebalance", had.AutoRebalance)
	if had.Group != "" {
		groups, _ := list(c, conn, "/cluster/ha/groups") // newer clusters have rules instead
		if slices.ContainsFunc(groups, func(g object) bool { return loose.Text(g["group"]) == had.Group }) {
			form.Add("group", had.Group)
		}
	}
	_, err := change(c, conn, http.MethodPost, "/cluster/ha/resources", form)
	return err
}

func addReplication(c *api.Call, conn proxmox.Connection, j guests.Replication) error {
	form := proxmox.Form{{"id", j.ID}, {"target", j.Target}, {"type", "local"}}
	text(&form, "schedule", j.Schedule)
	number(&form, "rate", j.Rate)
	text(&form, "comment", j.Comment)
	if j.Disabled != nil && *j.Disabled != 0 {
		form.Add("disable", "1")
	}
	_, err := change(c, conn, http.MethodPost, "/cluster/replication", form)
	return err
}

// putBack gives the guest on the source what it had, after a move that failed.
func (r *restore) putBack(c *api.Call, conn proxmox.Connection, log *slog.Logger) {
	if had := r.Capture.HA; had != nil {
		if err := addHA(c, conn, had.ID, "", had); err != nil {
			log.Warn("cannot put high availability back after a copy that failed", "had", had, "error", err)
		}
	}
	for _, j := range r.Capture.Replication {
		if err := addReplication(c, conn, j); err != nil {
			log.Warn("cannot put a replication job back after a copy that failed", "had", j, "error", err)
		}
	}
}

// apply sets the guest up on the target. It reports whether all of it worked.
func (r *restore) apply(c *api.Call, conn proxmox.Connection, kind, vmid string, log *slog.Logger) bool {
	ok := true
	if r.HA && r.Capture.HA != nil {
		if err := addHA(c, conn, resourceID(kind, vmid), r.state, r.Capture.HA); err != nil {
			log.Warn("cannot set up high availability after a copy", "target", conn.ID, "error", err)
			ok = false
		}
	}
	if r.Replication && r.target != "" {
		j := guests.Replication{Target: r.target, Schedule: r.schedule, Rate: r.rate}
		if len(r.Capture.Replication) > 0 {
			had := r.Capture.Replication[0]
			j.Comment = had.Comment
			if j.Schedule == "" {
				j.Schedule = had.Schedule
			}
			if j.Rate == nil {
				j.Rate = had.Rate
			}
		}
		j.ID = freeJob(c, conn, vmid)
		if err := addReplication(c, conn, j); err != nil {
			log.Warn("cannot set up replication after a copy", "target", conn.ID, "error", err)
			ok = false
		}
	}
	return ok
}

// freeJob returns the first free name of a replication job of a guest.
func freeJob(c *api.Call, conn proxmox.Connection, vmid string) string {
	jobs, _ := guests.Replications(c.Context(), c.Proxmox, conn, vmid) // Proxmox refuses a name in use
	for n := 0; ; n++ {
		id := fmt.Sprintf("%s-%d", vmid, n)
		if !slices.ContainsFunc(jobs, func(j guests.Replication) bool { return j.ID == id }) {
			return id
		}
	}
}

// sweep removes what still names a guest that Proxmox deleted at the end of its
// copy, so that a new guest with the number does not inherit it. It looks before
// each step whether there is such a guest already.
func (j *journey) sweep(c *api.Call, log *slog.Logger) {
	free := func(step string) bool {
		all, err := list(c, j.from, "/cluster/resources?type=vm")
		switch {
		case err != nil || all == nil:
			log.Warn("leftovers of a guest stay: cannot tell whether its number is free", "step", step, "error", err)
			return false
		case find(all, j.vmid) != nil:
			log.Warn("leftovers of a guest stay: its number is in use again", "step", step)
			return false
		}
		return true
	}
	for _, step := range []struct {
		name string
		run  func(*api.Call, *slog.Logger) error
	}{{"pool", j.sweepPool}, {"access", j.sweepAccess}, {"firewall", j.sweepFirewall}, {"backup jobs", j.sweepBackups}} {
		if step.name == "pool" && j.pool == "" {
			continue
		}
		if !free(step.name) {
			return
		}
		if err := step.run(c, log); err != nil {
			log.Warn("cannot remove what is left of a guest", "step", step.name, "error", err)
		}
	}
}

// leavePool takes a guest out of a pool. One that is not in it is fine.
func leavePool(c *api.Call, conn proxmox.Connection, pool, vmid string) error {
	_, err := change(c, conn, http.MethodPut, "/pools/"+proxmox.Escape(pool), proxmox.Form{{"vms", vmid}, {"delete", "1"}})
	if err != nil && strings.Contains(err.Error(), "is not a pool member") {
		return nil
	}
	return err
}

func (j *journey) sweepPool(c *api.Call, _ *slog.Logger) error {
	return leavePool(c, j.from, j.pool, j.vmid)
}

func (j *journey) sweepAccess(c *api.Call, _ *slog.Logger) error {
	all, err := list(c, j.from, "/access/acl")
	for _, r := range all {
		field := map[string]string{"user": "users", "group": "groups", "token": "tokens"}[loose.Text(r["type"])]
		who, role := loose.Text(r["ugid"]), loose.Text(r["roleid"])
		if r["path"] != "/vms/"+j.vmid || field == "" || who == "" || role == "" {
			continue
		}
		if _, err := change(c, j.from, http.MethodPut, "/access/acl", proxmox.Form{{"path", "/vms/" + j.vmid}, {"roles", role}, {"delete", "1"}, {field, who}}); err != nil {
			return err
		}
	}
	return err
}

func (j *journey) sweepFirewall(c *api.Call, _ *slog.Logger) error {
	base := at(j.node, j.kind, j.vmid) + "/firewall"
	drop := func(path string) error { _, err := change(c, j.from, http.MethodDelete, base+path, nil); return err }
	rules, err := list(c, j.from, base+"/rules")
	if err != nil {
		return err
	}
	var positions []int
	for _, r := range rules {
		if n, ok := loose.Whole(r["pos"]); ok {
			positions = append(positions, n)
		}
	}
	slices.Sort(positions)
	for _, n := range slices.Backward(positions) { // the others move up
		if err := drop("/rules/" + strconv.Itoa(n)); err != nil {
			return err
		}
	}
	for _, kind := range []struct{ path, query string }{{"/aliases", ""}, {"/ipset", "?force=1"}} {
		all, err := list(c, j.from, base+kind.path)
		if err != nil {
			return err
		}
		for _, r := range all {
			if name := loose.Text(r["name"]); name != "" {
				if err := drop(kind.path + "/" + url.PathEscape(name) + kind.query); err != nil {
					return err
				}
			}
		}
	}
	options, err := proxmox.Get[object](c.Context(), c.Proxmox, j.from, base+"/options")
	if err != nil {
		return err
	}
	var set []string
	for name := range options {
		if name != "digest" {
			set = append(set, name)
		}
	}
	if len(set) == 0 {
		return nil
	}
	slices.Sort(set)
	_, err = change(c, j.from, http.MethodPut, base+"/options", proxmox.Form{{"delete", strings.Join(set, ",")}})
	return err
}

// without takes a guest out of a list such as "100,101".
func without(v any, vmid string) (rest string, had bool) {
	all := strings.FieldsFunc(loose.Text(v), func(r rune) bool { return strings.ContainsRune(",; \t\r\n", r) })
	kept := slices.DeleteFunc(slices.Clone(all), func(id string) bool { return id == vmid })
	return strings.Join(kept, ","), len(kept) < len(all)
}

// sweepBackups takes the guest out of the backup jobs. A job of this guest only
// is deleted, because one without guests would back up nothing or all.
func (j *journey) sweepBackups(c *api.Call, log *slog.Logger) error {
	jobs, err := list(c, j.from, "/cluster/backup")
	for _, job := range jobs {
		id, _ := job["id"].(string)
		kind, typed := job["type"]
		if id == "" || typed && kind != "vzdump" {
			continue
		}
		method, form := http.MethodPut, proxmox.Form(nil)
		if only, there := job["vmid"]; there {
			rest, had := without(only, j.vmid)
			if !had {
				continue
			}
			if form = (proxmox.Form{{"vmid", rest}}); rest == "" {
				method, form = http.MethodDelete, nil
			}
		} else {
			rest, had := without(job["exclude"], j.vmid)
			if !had {
				continue
			}
			if form = (proxmox.Form{{"exclude", rest}}); rest == "" {
				form = proxmox.Form{{"delete", "exclude"}}
			}
		}
		if _, err := change(c, j.from, method, "/cluster/backup/"+proxmox.Escape(id), form); err != nil {
			log.Warn("cannot take a guest out of a backup job", "job", id, "error", err)
		}
	}
	return err
}
