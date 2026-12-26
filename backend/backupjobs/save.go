package backupjobs

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
)

// named is the text of a field as it is sent to Proxmox, or "" when it is not
// sent. Every check of a name must use this text.
func named(body loose.Object, field string) string {
	if !loose.Truthy(body[field]) {
		return ""
	}
	return pveform.Text(body[field])
}

// targets are the storages a body makes the job write to.
func targets(body loose.Object) (out []string) {
	if s := named(body, "storage"); s != "" {
		out = append(out, s)
	}
	if s := named(body, "fleecingStorage"); s != "" && loose.Truthy(body["fleecing"]) {
		out = append(out, s)
	}
	return out
}

// checkSelection holds the selection of a tenant to one of its pools. A list of
// guests would go on backing up one that has left the pool.
func (v view) checkSelection(body loose.Object) error {
	pool := named(body, "pool")
	switch {
	case body["selectionMode"] != "pool":
		return forbidden(`Tenant backup jobs must use selectionMode="pool" — pick a vDC pool to back up.`)
	case pool == "":
		return forbidden("Tenant backup jobs require a pool.")
	case !v.pools.Has(pool):
		return forbidden(fmt.Sprintf(`Pool "%s" is not authorised for this tenant.`, pool))
	}
	return nil
}

// checkPlaces holds the places a body names to those of the tenant.
func (v view) checkPlaces(body loose.Object) error {
	if s := named(body, "storage"); s != "" && !v.part.Writable.Has(s) {
		return forbidden(fmt.Sprintf(`Storage "%s" is not authorised for this tenant.`, s))
	}
	if n := named(body, "node"); n != "" && !v.part.Nodes.Has(n) {
		return forbidden(fmt.Sprintf(`Node "%s" is not authorised for this tenant.`, n))
	}
	if s := named(body, "fleecingStorage"); s != "" && loose.Truthy(body["fleecing"]) && !v.part.Writable.Has(s) {
		return forbidden(fmt.Sprintf(`Fleecing storage "%s" is not authorised for this tenant.`, s))
	}
	if ns, _ := body["namespace"].(string); ns != "" && !v.part.Namespaces.Has(ns) {
		return forbidden(fmt.Sprintf(`PBS namespace "%s" is not authorised for this tenant on this connection.`, ns))
	}
	return nil
}

// checkNamespace refuses a namespace the storage does not have. It is a
// property of the storage, so it is never sent with the job.
func checkNamespace(c *api.Call, conn proxmox.Connection, storage string, wanted any) error {
	ns := namespace(wanted)
	if ns == "" || storage == "" {
		return nil
	}
	s, err := proxmox.Get[row](c.Context(), c.Proxmox, conn, "/storage/"+proxmox.Escape(storage))
	if err != nil {
		return nil // Proxmox itself refuses a job for an unknown storage
	}
	has := namespace(s["namespace"])
	if has == ns {
		return nil
	}
	where := "the root namespace"
	if has != "" {
		where = fmt.Sprintf(`namespace "%s"`, has)
	}
	return &api.Refusal{Status: http.StatusBadRequest, Body: map[string]string{
		"error": fmt.Sprintf(`The PBS namespace is set on the storage, not on the job: storage "%s" writes to %s, not "%s". Pick a storage bound to that namespace.`, storage, where, ns),
		"code":  "namespace_storage_mismatch", "storage": storage, "storageNamespace": has, "namespace": ns,
	}}
}

// selection returns the guests a job names. named is false for a job that takes
// all guests or a pool. A body that says nothing about it leaves the job as it is.
func selection(body loose.Object, stored row) (vmids []string, named bool) {
	raw := body["vmids"]
	if _, isNumber := raw.(float64); isNumber {
		raw = nil // it is not sent, so the job would keep the guests it has
	}
	switch body["selectionMode"] {
	case "all", "pool":
		return nil, false
	case "include":
	default:
		if stored != nil {
			if pveform.Text(stored["all"]) == "1" || loose.Truthy(stored["pool"]) {
				return nil, false
			}
			raw = stored["vmid"]
		}
	}
	switch v := raw.(type) {
	case []any:
		for _, id := range v {
			vmids = append(vmids, strings.TrimSpace(pveform.Text(id)))
		}
	case string, float64:
		vmids = split(v)
	}
	return slices.DeleteFunc(vmids, func(id string) bool { return id == "" }), true
}

// joined is the list of a field as Proxmox takes it, or "" for none.
func joined(body loose.Object, field string) (string, error) {
	switch v := body[field].(type) {
	case []any:
		return pveform.Text(v), nil
	case string:
		if v != "" {
			return "", api.Refuse(http.StatusInternalServerError, field+" is not a list")
		}
	}
	return "", nil
}

func create(c *api.Call) error {
	const permission = "backup.job.create"
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return err
	}
	id, storage := c.Param("id"), named(body, "storage")
	if storage == "" {
		if err := c.Can(permission, authz.Connection(id)); err != nil {
			return err
		}
	}
	for _, t := range targets(body) {
		if err := c.Can(permission, authz.Storage(id, t)); err != nil {
			return err
		}
	}
	conn, err := c.PVE(id)
	if err != nil {
		return err
	}
	if storage != "" {
		l, err := limitOf(c, permission)
		if err != nil {
			return err
		}
		if l.some {
			vmids, named := selection(body, nil)
			if err := checkGuests(c, conn, named, vmids); err != nil {
				return err
			}
		}
	}
	v, err := viewOf(c, false)
	if err != nil {
		return err
	}
	if v.masked {
		if err := v.checkSelection(body); err != nil {
			return err
		}
		if err := v.checkPlaces(body); err != nil {
			return err
		}
	}
	if storage == "" {
		return api.Refuse(http.StatusBadRequest, "Storage is required")
	}
	if body["selectionMode"] == "pool" && named(body, "pool") == "" {
		return api.Refuse(http.StatusBadRequest, "Pool is required")
	}
	if err := checkNamespace(c, conn, storage, body["namespace"]); err != nil {
		return err
	}

	var f proxmox.Form
	send(&f, body, "storage", "storage", "schedule", "schedule", "node", "node", "mode", "mode", "compress", "compress")
	switch body["selectionMode"] {
	case "all":
		f.Add("all", "1")
		err = sendList(&f, body, "excludedVmids", "exclude")
	case "include":
		err = sendList(&f, body, "vmids", "vmid")
	case "pool":
		send(&f, body, "pool", "pool")
	}
	if err != nil {
		return err
	}
	f.Add("enabled", pveform.Flag(body["enabled"]))
	send(&f, body, "comment", "comment", "mailto", "mailto")
	sendOptions(&f, body, nil)
	if loose.Truthy(body["repeatMissed"]) {
		f.Add("repeat-missed", "1")
	}
	raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "POST", Path: "/cluster/backup", Body: f})
	if err != nil {
		return err
	}
	audit.Called(c.Context(), named(body, "comment"))
	return c.JSON(http.StatusOK, answer{raw, "Backup job created successfully"})
}

// send adds the fields that are not empty, given as pairs of the name in the
// body and the name Proxmox knows.
func send(f *proxmox.Form, body loose.Object, pairs ...string) {
	for i := 0; i < len(pairs); i += 2 {
		if value := named(body, pairs[i]); value != "" {
			f.Add(pairs[i+1], value)
		}
	}
}

func sendList(f *proxmox.Form, body loose.Object, field, name string) error {
	list, err := joined(body, field)
	if list != "" {
		f.Add(name, list)
	}
	return err
}

// sendOptions adds what a new and a changed job have in common. prune is the
// retention the job has.
func sendOptions(f *proxmox.Form, body loose.Object, prune any) {
	send(f, body, "mailnotification", "mailnotification", "notificationMode", "notification-mode")
	var keep []string
	if !loose.Truthy(body["keepAll"]) {
		for _, period := range []string{"Last", "Hourly", "Daily", "Weekly", "Monthly", "Yearly"} {
			if n := named(body, "keep"+period); n != "" {
				keep = append(keep, "keep-"+strings.ToLower(period)+"="+n)
			}
		}
	}
	retention := strings.Join(keep, ",")
	if retention == "" {
		retention = withKeepLast(body["maxfiles"], prune)
	}
	if retention != "" {
		f.Add("prune-backups", retention)
	}
	send(f, body, "notesTemplate", "notes-template", "bwlimit", "bwlimit", "zstd", "zstd", "ioWorkers", "io-workers")
	if loose.Truthy(body["fleecing"]) {
		option := "enabled=1"
		if s := named(body, "fleecingStorage"); s != "" {
			option += ",storage=" + s
		}
		f.Add("fleecing", option)
	}
	if body["pbsChangeDetectionMode"] != "default" {
		send(f, body, "pbsChangeDetectionMode", "pbs-change-detection-mode")
	}
}

func change(c *api.Call) error {
	const permission = "backup.job.edit"
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return err
	}
	l, err := may(c, permission)
	if err != nil {
		return err
	}
	for _, t := range targets(body) {
		if err := c.Can(permission, authz.Storage(c.Param("id"), t)); err != nil {
			return err
		}
	}
	conn, err := c.PVE(c.Param("id"))
	if err != nil {
		return err
	}
	j, v, err := job(c, conn, l, permission)
	if err != nil {
		return err
	}
	if l.some {
		vmids, named := selection(body, j)
		if err := checkGuests(c, conn, named, vmids); err != nil {
			return err
		}
	}
	if v.masked {
		if slices.ContainsFunc([]string{"selectionMode", "pool", "vmids", "excludedVmids"}, func(name string) bool { return loose.Truthy(body[name]) }) {
			if err := v.checkSelection(body); err != nil {
				return err
			}
		}
		if err := v.checkPlaces(body); err != nil {
			return err
		}
	}
	storage := named(body, "storage")
	if storage == "" {
		storage = loose.Text(j["storage"])
	}
	if err := checkNamespace(c, conn, storage, body["namespace"]); err != nil {
		return err
	}
	f, err := changes(body, j["prune-backups"])
	if err != nil {
		return err
	}
	raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "PUT", Path: jobPath(c), Body: f})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, answer{raw, "Backup job updated successfully"})
}

// changes is the form for the fields a body has. An empty one is deleted.
func changes(body loose.Object, prune any) (proxmox.Form, error) {
	var f proxmox.Form
	drop := func(names ...string) {
		for _, name := range names {
			f.Add("delete", name)
		}
	}
	setOrDrop := func(name string) {
		if named(body, name) != "" {
			send(&f, body, name, name)
		} else if body.Has(name) {
			drop(name)
		}
	}
	send(&f, body, "storage", "storage")
	if body.Has("schedule") {
		f.Add("schedule", pveform.Text(body["schedule"]))
	}
	setOrDrop("node")
	send(&f, body, "mode", "mode", "compress", "compress")
	var err error
	switch body["selectionMode"] {
	case "all":
		f.Add("all", "1")
		drop("vmid", "pool")
		before := len(f)
		if err = sendList(&f, body, "excludedVmids", "exclude"); len(f) == before {
			drop("exclude")
		}
	case "include":
		f.Add("all", "0")
		drop("pool", "exclude")
		err = sendList(&f, body, "vmids", "vmid")
	case "pool":
		f.Add("all", "0")
		drop("vmid", "exclude")
		send(&f, body, "pool", "pool")
	}
	if err != nil {
		return nil, err
	}
	if body.Has("enabled") {
		f.Add("enabled", pveform.Flag(body["enabled"]))
	}
	setOrDrop("comment")
	setOrDrop("mailto")
	sendOptions(&f, body, prune)
	if body.Has("repeatMissed") {
		f.Add("repeat-missed", pveform.Flag(body["repeatMissed"]))
	}
	return f, nil
}

var digits = regexp.MustCompile(`^\d+$`)

// addGuest adds one guest to a job, and leaves the rest of the job as it is.
func addGuest(c *api.Call) error {
	id := c.Param("id")
	body, _ := loose.ReadOr(c.R.Body)
	vmid := strings.TrimSpace(loose.Text(body["vmid"]))
	if !digits.MatchString(vmid) {
		return api.Refuse(http.StatusBadRequest, "Missing or invalid parameters")
	}
	if err := c.Can("backup.job.edit", authz.Connection(id)); err != nil {
		return err
	}
	v, err := viewOf(c, false)
	if err != nil {
		return err
	}
	if v.masked {
		return forbidden("Not available to a vDC tenant")
	}
	conn, err := c.PVE(id)
	if err != nil {
		return err
	}
	all, err := guests(c, conn)
	if err != nil {
		return err
	}
	at := slices.IndexFunc(all, func(r row) bool { return loose.Text(r["vmid"]) == vmid })
	if at < 0 {
		return api.Refuse(http.StatusNotFound, "Guest not found")
	}
	j, err := proxmox.Get[row](c.Context(), c.Proxmox, conn, jobPath(c))
	if absent(err) {
		return errNoJob
	}
	if err != nil {
		return err
	}
	set, drop, reason := WithGuest(j, vmid, loose.Text(all[at]["node"]))
	if reason != "" {
		return &api.Refusal{Status: http.StatusConflict, Body: map[string]string{"error": "This job cannot take the guest", "reason": reason}}
	}
	var f proxmox.Form
	for name, value := range set {
		f.Add(name, value)
	}
	if len(drop) > 0 {
		f.Add("delete", strings.Join(drop, ","))
	}
	enabled := j["enabled"] == nil || on(j["enabled"]) || j["enabled"] == "1"
	entry := audit.Entry{Action: "update", Category: "backups", ResourceType: "backup_job", ResourceID: id + ":" + c.Param("jobId"), ResourceName: c.Param("jobId"),
		Details: row{"connectionId": id, "operation": "add_guest", "vmid": json.Number(vmid), "set": set, "delete": drop, "jobDisabled": !enabled}}
	if name, ok := all[at]["name"]; ok {
		entry.Details["guestName"] = name
	}
	_, failed := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "PUT", Path: jobPath(c), Body: f})
	if failed != nil {
		entry.Status, entry.Error = audit.Failure, failed.Error()
	}
	if _, err := c.Audit.Record(c.Context(), entry); err != nil {
		c.Log.Error("cannot write the audit row of a backup job", "error", err)
	}
	if failed != nil {
		return failed
	}
	return c.JSON(http.StatusOK, data{row{"jobId": c.Param("jobId"), "vmid": json.Number(vmid), "disabled": !enabled}})
}

var separators = regexp.MustCompile(`[,;\s]+`)

func words(v any) []string {
	return slices.DeleteFunc(separators.Split(loose.Text(v), -1), func(s string) bool { return s == "" })
}

// WithGuest finds the change that makes a job back up one guest more, or the
// reason why it cannot: pool, other_node, already or no_selection.
func WithGuest(j row, vmid, node string) (set map[string]string, drop []string, reason string) {
	set, drop = map[string]string{}, []string{}
	listed, excluded := words(j["vmid"]), words(j["exclude"])
	switch {
	case loose.Truthy(j["pool"]):
		reason = "pool"
	case loose.Truthy(j["node"]) && loose.Text(j["node"]) != node:
		reason = "other_node"
	case loose.Truthy(j["vmid"]):
		if slices.Contains(listed, vmid) {
			reason = "already"
			break
		}
		set["vmid"] = strings.Join(append(listed, vmid), ",")
	case on(j["all"]) || j["all"] == "1":
		if !slices.Contains(excluded, vmid) {
			reason = "already"
			break
		}
		excluded = slices.DeleteFunc(excluded, func(id string) bool { return id == vmid })
		if len(excluded) > 0 {
			set["exclude"] = strings.Join(excluded, ",")
		} else {
			drop = append(drop, "exclude")
		}
	default:
		reason = "no_selection"
	}
	return set, drop, reason
}
