package backupjobs

import (
	"cmp"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

func listJobs(c *api.Call) error {
	l, err := may(c, "backup.job.view")
	if err != nil {
		return err
	}
	create, err := limitOf(c, "backup.job.create")
	if err != nil {
		return err
	}
	edit, err := limitOf(c, "backup.job.edit")
	if err != nil {
		return err
	}
	conn, err := c.PVE(c.Param("id"))
	if err != nil {
		return err
	}
	v, err := viewOf(c, false)
	if err != nil {
		return err
	}
	ctx := c.Context()
	jobs, err := proxmox.Get[[]row](ctx, c.Proxmox, conn, "/cluster/backup")
	if err != nil {
		return err
	}
	storages, err := proxmox.Get[[]row](ctx, c.Proxmox, conn, "/storage")
	if err != nil {
		return err
	}
	nodes, err := proxmox.Get[[]row](ctx, c.Proxmox, conn, "/nodes")
	if err != nil {
		return err
	}
	var use []row // of the storages, unless the node does not say
	if i := slices.IndexFunc(nodes, func(n row) bool { return n["status"] == "online" }); i >= 0 {
		use, _ = proxmox.Get[[]row](ctx, c.Proxmox, conn, "/nodes/"+proxmox.Escape(loose.Text(nodes[i]["node"]))+"/storage")
	}

	shown := []row{}
	for _, j := range jobs {
		if v.owns(j) && l.allows(loose.Text(j["storage"])) {
			shown = append(shown, describe(j, storages))
		}
	}
	// The rest fills the choices for a new or changed job, so it has only what
	// the caller may use in one. An ISO library of a tenant is no such storage.
	targets, plain := []row{}, []row{}
	for _, s := range storages {
		name := loose.Text(s["storage"])
		if !strings.Contains(loose.Text(s["content"]), "backup") || !create.allows(name) && !edit.allows(name) || v.masked && !v.part.Writable.Has(name) {
			continue
		}
		short, long := storage(s), storage(s)
		var used row
		if i := slices.IndexFunc(use, func(u row) bool { return loose.Text(u["storage"]) == name }); i >= 0 {
			used = use[i]
		}
		for _, field := range []string{"total", "used", "avail"} {
			if long[field] = used[field]; !loose.Truthy(used[field]) {
				long[field] = 0
			}
		}
		targets, plain = append(targets, long), append(plain, short)
	}
	places := []row{}
	for _, n := range nodes {
		if v.masked && !v.part.Nodes.Has(loose.Text(n["node"])) {
			continue
		}
		p := row{"online": n["status"] == "online"}
		copyFields(p, n, "node", "status")
		places = append(places, p)
	}
	return c.JSON(http.StatusOK, data{row{"jobs": shown, "storages": targets, "allBackupStorages": plain, "nodes": places}})
}

// copyFields copies the fields that are there.
func copyFields(to, from row, names ...string) {
	for _, name := range names {
		if v, ok := from[name]; ok {
			to[name] = v
		}
	}
}

func storage(s row) row {
	out := row{"enabled": s["enabled"] != 0.0, "shared": s["shared"] == 1.0, "isPbs": s["type"] == "pbs", "namespace": namespace(s["namespace"]), "datastore": loose.Text(s["datastore"])}
	copyFields(out, s, "type", "content")
	if name, ok := s["storage"]; ok {
		out["id"], out["name"] = name, name
	}
	return out
}

// namespace is a Backup Server namespace without the slashes around it. The
// root is "".
func namespace(v any) string {
	s, _ := v.(string)
	return strings.Trim(strings.TrimSpace(s), "/")
}

func on(v any) bool { return v == 1.0 || v == true }

func split(v any) []string {
	out := strings.Split(loose.Text(v), ",")
	for i := range out {
		out[i] = strings.TrimSpace(out[i])
	}
	return out
}

var storageOption = regexp.MustCompile(`storage=([^\s,]+)`)

// describe turns a job of Proxmox into the form the API shows.
func describe(j row, storages []row) row {
	text := func(name, other string) any {
		if v := j[name]; loose.Truthy(v) {
			return v
		}
		return other
	}
	orNull := func(name string) any {
		if v := j[name]; loose.Truthy(v) {
			return v
		}
		return nil
	}
	mode, vmids, excluded := "all", []string{}, []string{}
	switch {
	case on(j["all"]):
		if loose.Truthy(j["exclude"]) {
			excluded = split(j["exclude"])
		}
	case loose.Truthy(j["vmid"]):
		mode, vmids = "include", split(j["vmid"])
	case loose.Truthy(j["pool"]):
		mode = "pool"
	}
	fleecing, fleecingStorage := false, any("")
	switch f := j["fleecing"].(type) {
	case string:
		fleecing = strings.Contains(f, "enabled=1")
		if m := storageOption.FindStringSubmatch(f); m != nil {
			fleecingStorage = m[1]
		}
	case row:
		if fleecing = on(f["enabled"]); loose.Truthy(f["storage"]) {
			fleecingStorage = f["storage"]
		}
	default:
		fleecing = on(f)
	}
	// Proxmox keeps the namespace with the storage, not with the job.
	in := ""
	if i := slices.IndexFunc(storages, func(s row) bool { return loose.Text(s["storage"]) == loose.Text(j["storage"]) }); i >= 0 {
		in = namespace(storages[i]["namespace"])
	}
	out := row{
		"enabled": on(j["enabled"]), "schedule": text("schedule", "00:00"), "node": orNull("node"), "mode": text("mode", "snapshot"), "compress": text("compress", "zstd"),
		"mailnotification": text("mailnotification", "always"), "mailto": text("mailto", ""), "comment": text("comment", ""),
		"selectionMode": mode, "vmids": vmids, "excludedVmids": excluded, "pool": orNull("pool"), "namespace": in,
		"pruneBackups": orNull("prune-backups"), "protected": j["protected"] == 1.0,
		"notificationMode": text("notification-mode", "auto"), "notificationTarget": text("notification-target", ""),
		"repeatMissed": on(j["repeat-missed"]) || j["repeat-missed"] == "1", "notesTemplate": text("notes-template", ""),
		"fleecing": fleecing, "fleecingStorage": fleecingStorage, "bwlimit": orNull("bwlimit"), "ioWorkers": orNull("io-workers"), "zstd": orNull("zstd"),
		"pbsChangeDetectionMode": text("pbs-change-detection-mode", "default"), "nextRun": orNull("next-run"), "_raw": j,
	}
	copyFields(out, j, "id", "storage")
	if files := j["maxfiles"]; files != nil {
		out["maxfiles"] = files
	} else if n, ok := keepLast(j["prune-backups"]); ok {
		out["maxfiles"] = n
	}
	return out
}

var keepLastOption = regexp.MustCompile(`keep-last=(\d+)`)

// keepLast reads how many backups a retention keeps at least.
func keepLast(prune any) (float64, bool) {
	switch p := prune.(type) {
	case string:
		if m := keepLastOption.FindStringSubmatch(p); m != nil {
			n, err := strconv.ParseFloat(m[1], 64)
			return n, err == nil
		}
	case row:
		return loose.Numeric(p["keep-last"])
	}
	return 0, false
}

// withKeepLast turns the old "maxfiles" into a retention, which replaced it in
// Proxmox VE 8, and keeps what else a job has. "" means nothing to send.
func withKeepLast(maxfiles, prune any) string {
	n, ok := leadingInt(maxfiles)
	if !ok || n <= 0 {
		return ""
	}
	last := "keep-last=" + strconv.Itoa(n)
	parts, found := []string{}, false
	add := func(name, whole string) {
		if name == "keep-last" {
			whole, found = last, true
		}
		parts = append(parts, whole)
	}
	switch p := prune.(type) {
	case string:
		for _, part := range split(p) {
			if part != "" {
				name, _, _ := strings.Cut(part, "=")
				add(name, part)
			}
		}
	case row:
		for _, name := range sortedKeys(p) {
			add(name, name+"="+loose.Text(p[name]))
		}
	}
	if !found {
		parts = append(parts, last)
	}
	return strings.Join(parts, ",")
}

// leadingInt is parseInt in JavaScript: the whole number a text starts with.
func leadingInt(v any) (int, bool) {
	s := strings.TrimSpace(loose.Text(v))
	end := 0
	for end < len(s) && (s[end] >= '0' && s[end] <= '9' || end == 0 && (s[0] == '-' || s[0] == '+')) {
		end++
	}
	n, err := strconv.Atoi(s[:end])
	return n, err == nil
}

func sortedKeys(r row) []string {
	keys := make([]string, 0, len(r))
	for k := range r {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return cmp.Or(loose.Compare(a, b), cmp.Compare(a, b)) })
	return keys
}
