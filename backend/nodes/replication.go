package nodes

import (
	"cmp"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func replication(r *request) error {
	empty := map[string]any{"jobs": []any{}, "nodes": []any{}, "guests": []any{}}
	found, err := r.get(r.at("/replication"))
	if err != nil {
		return beside(err, empty)
	}
	only := r.R.URL.Query().Get("guest")
	jobs := []Row{}
	for _, j := range rows(found) {
		if only != "" && field(j, "guest") != only {
			continue
		}
		job := pick(j, "id", "type", "guest", "target", "schedule", "rate", "comment", "lastSync=last_sync", "lastTry=last_try", "nextSync=next_sync", "duration", "failCount=fail_count", "error")
		job["enabled"], job["state"] = j["disable"] != 1.0, "unknown"
		if failed, _ := loose.Numeric(j["fail_count"]); failed > 0 {
			job["state"] = "error"
		} else if loose.Truthy(j["last_sync"]) {
			job["state"] = "ok"
		}
		jobs = append(jobs, job)
	}

	// These only fill the choices of a form.
	others := []Row{}
	all, _ := r.get("/nodes")
	for _, n := range rows(all) {
		if n["node"] != r.node {
			err := r.Can("node.view", authz.Node(r.id, nodeName(n)))
			if refused(err) {
				continue
			}
			if err != nil {
				return err
			}
			n = pick(n, "node", "status")
			n["online"] = n["status"] == "online"
			others = append(others, n)
		}
	}
	guests := []Row{}
	for _, kind := range []string{"qemu", "lxc"} {
		found, _ := r.get(r.at("/" + kind))
		for _, g := range rows(found) {
			g = pick(g, "vmid", "name", "status")
			g["type"] = kind
			guests = append(guests, g)
		}
	}
	slices.SortStableFunc(guests, func(a, b Row) int {
		x, _ := loose.Numeric(a["vmid"])
		y, _ := loose.Numeric(b["vmid"])
		return cmp.Compare(x, y)
	})
	return r.data(map[string]any{"jobs": jobs, "nodes": others, "guests": guests})
}

// mayReplicate checks a change of a replication job. The jobs belong to the
// whole cluster, so someone who only manages this node may change those of the
// guests that run here, and only send them to nodes they manage too.
func (r *request) mayReplicate(vmid, target string) error {
	const permission = "node.manage"
	denied := r.Can(permission, authz.Connection(r.id))
	if denied == nil || !refused(denied) {
		return denied
	}
	if target != "" {
		if err := r.Can(permission, authz.Node(r.id, target)); err != nil {
			return err
		}
	}
	guests, err := r.get("/cluster/resources?type=vm")
	if err != nil {
		return err
	}
	for _, g := range rows(guests) {
		if text(g["vmid"]) == vmid && g["node"] == r.node {
			return nil
		}
	}
	return denied
}

func number(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

func addReplication(r *request) error {
	in, err := body(r.Call)
	if err != nil {
		return err
	}
	if !loose.Truthy(in["guest"]) || !loose.Truthy(in["target"]) {
		return api.Refuse(http.StatusBadRequest, "guest and target are required")
	}
	guest, target := text(in["guest"]), text(in["target"])
	if !number(guest) {
		return api.Refuse(http.StatusBadRequest, "Invalid guest vmid")
	}
	if err := r.mayReplicate(guest, target); err != nil {
		return err
	}
	// Proxmox refuses a number that is taken, so a list that cannot be read
	// does no harm.
	existing, _ := r.get("/cluster/replication")
	next := 0
	for _, j := range rows(existing) {
		if field(j, "guest") == guest {
			_, n, _ := strings.Cut(field(j, "id"), "-")
			used, _ := strconv.Atoi(n)
			next = max(next, used+1)
		}
	}
	form := proxmox.Form{{"id", guest + "-" + strconv.Itoa(next)}, {"target", target}, {"type", "local"}}
	for _, name := range []string{"schedule", "rate", "comment"} {
		if loose.Truthy(in[name]) {
			form.Add(name, text(in[name]))
		}
	}
	if in["enabled"] == false {
		form.Add("disable", "1")
	}
	result, err := r.send(http.MethodPost, "/cluster/replication", form)
	if err != nil {
		return err
	}
	return r.JSON(http.StatusOK, map[string]any{"data": result, "success": true})
}

func changeReplication(r *request) error {
	in, err := body(r.Call)
	if err != nil {
		return err
	}
	if !loose.Truthy(in["jobId"]) {
		return api.Refuse(http.StatusBadRequest, "jobId is required")
	}
	job := in.String("jobId")
	if err := r.mayChangeJob(job); err != nil {
		return err
	}
	var (
		form    proxmox.Form
		dropped []string
	)
	if in.Has("schedule") {
		form.Add("schedule", text(in["schedule"]))
	}
	for _, name := range []string{"rate", "comment"} {
		switch v := in[name]; {
		case !in.Has(name):
		case v == nil || v == "":
			dropped = append(dropped, name)
		default:
			form.Add(name, text(v))
		}
	}
	if in.Has("enabled") {
		disable := "1"
		if loose.Truthy(in["enabled"]) {
			disable = "0"
		}
		form.Add("disable", disable)
	}
	if len(dropped) > 0 {
		form.Add("delete", strings.Join(dropped, ","))
	}
	_, err = r.send(http.MethodPut, "/cluster/replication/"+proxmox.Escape(job), form)
	return succeed(r.Call, err)
}

func (r *request) mayChangeJob(job string) error {
	vmid, ok := tenant.ReplicationGuest(job)
	if !ok {
		return api.Refuse(http.StatusBadRequest, "Invalid jobId")
	}
	return r.mayReplicate(vmid, "")
}

func deleteReplication(r *request) error {
	job := r.R.URL.Query().Get("jobId")
	if job == "" {
		return api.Refuse(http.StatusBadRequest, "jobId is required")
	}
	return r.deleteJob(job)
}

func deleteReplicationJob(r *request) error { return r.deleteJob(r.Param("jobId")) }

func (r *request) deleteJob(job string) error {
	if err := r.mayChangeJob(job); err != nil {
		return err
	}
	_, err := r.send(http.MethodDelete, "/cluster/replication/"+proxmox.Escape(job), nil)
	return succeed(r.Call, err)
}

func replicationLog(r *request) error {
	job := r.Param("jobId")
	if _, ok := tenant.ReplicationGuest(job); !ok {
		return api.Refuse(http.StatusBadRequest, "Invalid jobId")
	}
	limit := r.R.URL.Query().Get("limit")
	if limit == "" {
		limit = "50"
	}
	lines, err := r.log(r.at("/replication/" + proxmox.Escape(job) + "/log?limit=" + proxmox.Escape(limit)))
	if err != nil {
		return beside(err, []any{})
	}
	return r.data(lines)
}

func runReplication(r *request) error {
	job := r.Param("jobId")
	if err := r.mayChangeJob(job); err != nil {
		return err
	}
	result, err := r.send(http.MethodPost, r.at("/replication/"+proxmox.Escape(job)+"/schedule_now"), nil)
	if err != nil {
		return err
	}
	return r.JSON(http.StatusOK, map[string]any{"success": true, "data": result})
}
