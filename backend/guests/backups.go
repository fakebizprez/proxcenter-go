package guests

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// backup is one backup of a guest.
type backup struct {
	show     object
	time     float64 // in seconds
	undated  bool
	size     float64
	onServer bool // on a Backup Server, not a storage of the cluster
	verified bool
}

// server is a Backup Server.
type server struct{ ID, Name, BaseURL, Fingerprint string }

// place is where a Backup Server keeps backups.
type place struct{ store, namespace string }

var onlyDigits = regexp.MustCompile(`^[0-9]+$`)

// backups answers GET backups: every backup of a guest on the Backup Servers
// and, when asked with scanVzdump, on the storages of its cluster.
//
// Unlike other routes with a key, the path has only the number of the guest.
// Guests of several clusters may share it, so someone without a global right
// must name the guest's connection, and sees only the places that cluster
// backs up to.
func backups(c *api.Call) error {
	vmid, query := c.Param("vmid"), c.R.URL.Query()
	if !onlyDigits.MatchString(vmid) {
		return api.Refuse(http.StatusBadRequest, "Invalid vmid")
	}
	connection, kind := query.Get("connectionId"), query.Get("type")
	everywhere, err := allowedOr(c.CanGlobally("backup.view"))
	if err != nil {
		return err
	}
	if !everywhere {
		if kind, err = mayViewBackups(c, connection, kind, vmid); err != nil {
			return err
		}
	}
	if connection != "" {
		guestType := map[string]string{"vm": "qemu", "ct": "lxc"}[kind]
		if err := c.Tenants.CheckGuests(c.Context(), c.Clusters(), c.Caller.Tenant, tenant.GuestCheck{
			Connection: connection, Type: guestType, AnyType: guestType == "", AnyNode: true, VMIDs: []string{vmid},
		}); err != nil {
			return err
		}
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	scope, masked := infra.Mask()
	servers, err := backupServers(c, infra)
	if err != nil {
		return err
	}

	warnings := []string{}
	var conn proxmox.Connection
	var storages []object
	known := false
	if connection != "" {
		if conn, err = c.PVE(connection); err == nil {
			storages, err = proxmox.Get[[]object](c.Context(), c.Proxmox, conn, "/storage")
		}
		if known = err == nil; !known {
			warnings = append(warnings, "cluster storage config: "+err.Error())
		}
	}
	configured := len(servers) > 0
	if known {
		configured = slices.ContainsFunc(storages, func(st object) bool {
			return st["type"] == "pbs" && slices.ContainsFunc(servers, func(s server) bool { return s.is(st) })
		})
	}

	f := finder{c: c, vmid: vmid, kind: kind, locale: localeOf(c.R), zone: zone(c)}
	type found struct {
		backups  []backup
		warnings []string
	}
	var archives found
	scan := query.Has("scanVzdump") && query.Get("scanVzdump") != "0" && query.Get("scanVzdump") != "false" && known && !masked
	jobs := []func(){}
	if scan {
		jobs = append(jobs, func() { archives.backups, archives.warnings = f.archives(conn, storages, query.Get("node")) })
	}
	onServers := make([]found, len(servers))
	for i, s := range servers {
		jobs = append(jobs, func() {
			var places []place // all when nil
			if masked {
				places = []place{}
				for _, n := range scope.Backups[s.ID] {
					places = append(places, place{n.Datastore, n.Namespace})
				}
			}
			if !everywhere {
				places = s.usedBy(storages, places)
			}
			onServers[i].backups, onServers[i].warnings = f.snapshots(s, places)
		})
	}
	_, _ = all(jobs, func(job func()) (struct{}, error) { job(); return struct{}{}, nil })

	list := archives.backups
	for _, s := range onServers {
		list, warnings = append(list, s.backups...), append(warnings, s.warnings...)
	}
	warnings = append(warnings, archives.warnings...)
	newestFirst(list)

	shown := make([]object, len(list))
	var size float64
	onServer, verified, protected := 0, 0, 0
	for i, b := range list {
		shown[i], size = b.show, size+b.size
		if b.onServer {
			onServer++
		}
		if b.verified {
			verified++
		}
		if loose.Truthy(b.show["protected"]) {
			protected++
		}
	}
	stats := object{
		"total": len(list), "totalSize": size, "totalSizeFormatted": bytesText(size), "pbsTotal": onServer,
		"verifiedCount": verified, "protectedCount": protected, "oldestBackup": nil, "newestBackup": nil,
	}
	if len(list) > 0 {
		stats["newestBackup"], stats["oldestBackup"] = shown[0]["backupTimeFormatted"], shown[len(shown)-1]["backupTimeFormatted"]
	}
	return c.JSON(http.StatusOK, body(object{
		"vmid": vmid, "backups": shown, "stats": stats, "warnings": warnings, "pbsConfigured": configured, "vzdumpScanned": scan,
	}))
}

// newestFirst sorts backups. Those without a time come last.
func newestFirst(list []backup) {
	slices.SortStableFunc(list, func(a, b backup) int {
		if a.undated != b.undated {
			if a.undated {
				return 1
			}
			return -1
		}
		return cmp.Compare(b.time, a.time)
	})
}

// mayViewBackups checks the right on the guest itself, with the node, pool and
// tags the cluster reports. It returns the kind of the guest as "vm" or "ct".
func mayViewBackups(c *api.Call, connection, kind, vmid string) (string, error) {
	refusal := api.Refuse(http.StatusForbidden, "Permission denied: backup.view")
	if connection == "" {
		return "", refusal
	}
	if _, err := c.Scope("backup.view"); err != nil {
		return "", err
	}
	grants, err := c.Grants()
	if err != nil {
		return "", err
	}
	conn, err := c.PVE(connection)
	if err != nil {
		return "", refusal // as for a guest that is not there
	}
	rows, err := proxmox.Get[[]object](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		return "", err
	}
	for _, r := range rows {
		is := "vm"
		if r["type"] == "lxc" {
			is = "ct"
		}
		if sameID(r["vmid"], vmid) && (kind == "" || kind == is) && tenant.CanGuest(grants, "backup.view", connection, loose.Text(r["node"]), r) {
			return is, nil
		}
	}
	return "", refusal
}

// backupServers returns the Backup Servers of the tenant: all for the provider,
// its own for an MSP, and those its virtual datacenters use for an IaaS tenant.
func backupServers(c *api.Call, infra tenant.Infra) ([]server, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT id, name, "baseUrl", coalesce(fingerprint, '') FROM "Connection"
		WHERE type = 'pbs' AND ($1 <> 'msp' OR tenant_id = $2) ORDER BY "createdAt", id`, string(infra.Kind), c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[server])
	if err != nil {
		return nil, err
	}
	if scope, masked := infra.Mask(); masked {
		found = slices.DeleteFunc(found, func(s server) bool { return scope == nil || len(scope.Backups[s.ID]) == 0 })
	}
	return found, nil
}

// is reports whether a storage of a cluster leads to this server: it has the
// same address as it is written, or the same certificate.
func (s server) is(storage object) bool {
	host := strings.ToLower(s.BaseURL)
	if u, err := url.Parse(s.BaseURL); err == nil && u.Hostname() != "" {
		host = strings.ToLower(u.Hostname())
	}
	name, ok := storage["server"].(string)
	if ok && strings.ToLower(strings.Trim(strings.TrimSpace(name), "[]")) == host {
		return true
	}
	mine := certificate(s.Fingerprint)
	return mine != "" && certificate(loose.Text(storage["fingerprint"])) == mine
}

func certificate(text string) string {
	hex := strings.Map(func(r rune) rune {
		if strings.ContainsRune("0123456789ABCDEF", r) {
			return r
		}
		return -1
	}, strings.ToUpper(text))
	if len(hex) != 64 {
		return ""
	}
	return hex
}

// usedBy returns the places the storages of a cluster use on this server, only
// those among allowed unless that is nil.
func (s server) usedBy(storages []object, allowed []place) []place {
	out := []place{}
	for _, st := range storages {
		at := place{loose.Text(st["datastore"]), loose.Text(st["namespace"])}
		if st["type"] == "pbs" && at.store != "" && s.is(st) && !slices.Contains(out, at) && (allowed == nil || slices.Contains(allowed, at)) {
			out = append(out, at)
		}
	}
	return out
}

// finder looks for the backups of one guest.
type finder struct {
	c      *api.Call
	vmid   string
	kind   string // "vm", "ct", or "" for both
	locale string
	zone   *time.Location
}

func (f finder) when(seconds float64) string {
	return localTime(time.UnixMilli(int64(seconds*1000)).In(f.zone), f.locale)
}

func (f finder) list(conn proxmox.Connection, path string, slow bool) ([]object, error) {
	data, err := f.c.Proxmox.PBS(f.c.Context(), conn, proxmox.Request{Path: path, Slow: slow})
	if err != nil || data == nil {
		return nil, err
	}
	var rows []object
	return rows, json.Unmarshal(data, &rows)
}

// snapshots reads the backups on a Backup Server, in the given places or in all
// when places is nil.
func (f finder) snapshots(s server, places []place) (out []backup, warnings []string) {
	if places != nil && len(places) == 0 {
		return nil, nil
	}
	// The servers were chosen by what the tenant may see.
	conn, err := f.c.Loader.PBSUnchecked(f.c.Context(), s.ID)
	if err == nil && places == nil {
		places, err = f.places(conn)
	}
	if err != nil {
		f.c.Log.Warn("cannot read a backup server", "connection", s.ID, "error", err)
		return nil, []string{"PBS " + s.Name + ": " + err.Error()}
	}
	stores := []string{}
	for _, p := range places {
		addNew(&stores, p.store)
	}
	type found struct {
		backups []backup
		err     error
	}
	results, _ := all(places, func(p place) (found, error) {
		list, err := f.in(s, conn, p)
		return found{list, err}, nil
	})
	// One namespace that fails hides its whole datastore, as in Node.
	for _, store := range stores {
		var list []backup
		var failure error
		for i, p := range places {
			if p.store == store {
				list = append(list, results[i].backups...)
				if failure == nil {
					failure = results[i].err
				}
			}
		}
		if failure != nil {
			f.c.Log.Warn("cannot read a datastore", "connection", s.ID, "datastore", store, "error", failure)
			warnings = append(warnings, s.Name+"/"+store+": "+failure.Error())
			continue
		}
		out = append(out, list...)
	}
	return out, warnings
}

// places lists every datastore with its namespaces.
func (f finder) places(conn proxmox.Connection) ([]place, error) {
	stores, err := f.list(conn, "/admin/datastore", false)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, st := range stores {
		if name := cmp.Or(loose.Text(st["store"]), loose.Text(st["name"])); name != "" {
			names = append(names, name)
		}
	}
	each, _ := all(names, func(name string) ([]place, error) {
		out := []place{{name, ""}}
		// An old server has no namespaces.
		rows, _ := f.list(conn, "/admin/datastore/"+proxmox.Escape(name)+"/namespace", false)
		for _, r := range rows {
			if ns := loose.Text(r["ns"]); ns != "" {
				out = append(out, place{name, ns})
			}
		}
		return out, nil
	})
	return slices.Concat(each...), nil
}

// in reads the backups of the guest in one namespace.
func (f finder) in(s server, conn proxmox.Connection, p place) ([]backup, error) {
	path, query := "/admin/datastore/"+proxmox.Escape(p.store), ""
	if p.namespace != "" {
		query = "?ns=" + proxmox.Escape(p.namespace)
	}
	rows, err := f.list(conn, path+"/snapshots"+query, true)
	if err != nil {
		return nil, err
	}
	rows = slices.DeleteFunc(rows, func(r object) bool {
		return loose.Text(r["backup-id"]) != f.vmid || f.kind != "" && r["backup-type"] != f.kind
	})
	note := func(r object) string { text, _ := r["comment"].(string); return strings.TrimSpace(text) }
	of := func(r object) string { return loose.Text(r["backup-type"]) + "/" + loose.Text(r["backup-id"]) }
	groups := map[string]string{}
	if slices.ContainsFunc(rows, func(r object) bool { return note(r) == "" }) {
		// The note of the group names a backup that has none.
		found, _ := f.list(conn, path+"/groups"+query, false)
		for _, g := range found {
			if text := note(g); text != "" {
				groups[of(g)] = text
			}
		}
	}
	out := make([]backup, 0, len(rows))
	for _, r := range rows {
		at, size := number(r["backup-time"]), number(r["size"])
		iso, formatted := "", "-"
		if at != 0 {
			iso, formatted = time.Unix(int64(at), 0).UTC().Format("2006-01-02T15:04:05Z"), f.when(at)
		}
		check, _ := r["verification"].(map[string]any)
		var checked any
		if loose.Truthy(check["upid"]) {
			checked = f.when(number(check["last-run"]))
		}
		files, _ := r["files"].([]any)
		if files == nil {
			files = []any{}
		}
		prefix := p.store + "/"
		if p.namespace != "" {
			prefix += p.namespace + "/"
		}
		out = append(out, backup{time: at, size: size, onServer: true, verified: check["state"] == "ok", show: object{
			"id": prefix + of(r) + "/" + loose.Text(r["backup-time"]), "source": "pbs",
			"pbsId": s.ID, "pbsName": s.Name, "pbsUrl": s.BaseURL, "datastore": p.store, "namespace": p.namespace,
			"backupPath": "backup/" + of(r) + "/" + iso, "backupType": r["backup-type"], "backupId": r["backup-id"],
			"vmName": cmp.Or(note(r), groups[of(r)]), "backupTime": at, "backupTimeFormatted": formatted, "backupTimeIso": iso,
			"size": size, "sizeFormatted": bytesText(size), "files": files, "fileCount": len(files),
			"verification": either(r["verification"], nil), "verified": check["state"] == "ok", "verifiedAt": checked,
			"protected": either(r["protected"], false), "owner": either(r["owner"], ""), "comment": either(r["comment"], ""),
		}})
	}
	return out, nil
}

// mostArchivePlaces limits how many storages of nodes one request reads.
const mostArchivePlaces = 32

type archivePlace struct{ node, storage string }

// archives reads the backups on the storages of the cluster.
func (f finder) archives(conn proxmox.Connection, storages []object, node string) (out []backup, warnings []string) {
	storages = slices.DeleteFunc(slices.Clone(storages), func(st object) bool {
		holds := slices.ContainsFunc(strings.Split(loose.Text(st["content"]), ","), func(s string) bool { return strings.TrimSpace(s) == "backup" })
		return loose.Text(st["storage"]) == "" || strings.EqualFold(loose.Text(st["type"]), "pbs") || !holds
	})
	if len(storages) == 0 {
		return nil, nil
	}
	resources, err := proxmox.Get[[]object](f.c.Context(), f.c.Proxmox, conn, "/cluster/resources")
	if err != nil {
		return nil, []string{"cluster topology: " + err.Error()}
	}
	places := archivePlaces(storages, resources, node)
	if len(places) > mostArchivePlaces {
		places = places[:mostArchivePlaces]
		warnings = append(warnings, fmt.Sprintf("vzdump scan truncated to %d node/storage pairs", mostArchivePlaces))
	}
	type found struct {
		rows []object
		err  error
	}
	results, _ := all(places, func(p archivePlace) (found, error) {
		rows, err := proxmox.Get[[]object](f.c.Context(), f.c.Proxmox, conn,
			"/nodes/"+proxmox.Escape(p.node)+"/storage/"+proxmox.Escape(p.storage)+"/content?content=backup&vmid="+f.vmid)
		return found{rows, err}, nil
	})
	seen := map[string]bool{}
	for i, p := range places {
		if err := results[i].err; err != nil {
			warnings = append(warnings, p.node+"/"+p.storage+": "+err.Error())
		}
		for _, r := range results[i].rows {
			volume := loose.Text(r["volid"])
			b, kind := f.archive(p, volume, r)
			if kind == "" || (f.kind == "vm" || f.kind == "ct") && kind != f.kind || seen[volume] {
				continue
			}
			seen[volume] = true
			out = append(out, b)
		}
	}
	newestFirst(out)
	return out, warnings
}

// archivePlaces returns which storages to read on which nodes: a shared one
// once, and a local one on every node that is up, because a backup stays where
// it was made. The node of the guest comes first.
func archivePlaces(storages, resources []object, node string) (out []archivePlace) {
	online := map[string]bool{}
	for _, r := range resources {
		if r["type"] == "node" && r["status"] == "online" {
			online[loose.Text(r["node"])] = true
		}
	}
	for _, st := range storages {
		name := loose.Text(st["storage"])
		var on []string
		told, shared := false, false
		for _, r := range resources {
			if r["type"] != "storage" || r["storage"] != name {
				continue
			}
			if n := loose.Text(r["node"]); online[n] {
				addNew(&on, n)
			}
			if r["shared"] != nil {
				told, shared = true, shared || number(r["shared"]) == 1
			}
		}
		if at := slices.Index(on, node); at > 0 {
			on = slices.Insert(slices.Delete(on, at, at+1), 0, node)
		}
		if !told {
			shared = loose.Truthy(st["shared"]) || slices.Contains(sharedTypes, loose.Text(st["type"]))
		}
		if shared && len(on) > 1 {
			on = on[:1]
		}
		for _, n := range on {
			out = append(out, archivePlace{n, name})
		}
	}
	slices.SortStableFunc(out, func(a, b archivePlace) int {
		switch {
		case a.node == node && b.node != node:
			return -1
		case a.node != node && b.node == node:
			return 1
		}
		return 0
	})
	return out
}

var archiveTime = regexp.MustCompile(`[0-9]{4}_[0-9]{2}_[0-9]{2}-[0-9]{2}_[0-9]{2}_[0-9]{2}`)

// archive reads one backup file. kind is empty for another file.
func (f finder) archive(p archivePlace, volume string, r object) (b backup, kind string) {
	switch {
	case strings.Contains(volume, "vzdump-qemu-"):
		kind = "vm"
	case strings.Contains(volume, "vzdump-lxc-"), strings.Contains(volume, "vzdump-openvz-"):
		kind = "ct"
	default:
		return b, ""
	}
	at, dated := r["ctime"].(float64)
	if !dated {
		// The name has the time of the node, whose zone is not known.
		if t, err := time.Parse("2006_01_02-15_04_05", archiveTime.FindString(volume)); err == nil {
			at, dated = float64(t.Unix()), true
		}
	}
	formatted := "-"
	if dated {
		formatted = f.when(at)
	}
	size, _ := r["size"].(float64)
	return backup{time: at, undated: !dated, size: size, show: object{
		"id": p.node + "/" + volume, "source": "vzdump", "volid": volume, "node": p.node, "storage": p.storage,
		"backupType": kind, "backupId": loose.Text(r["vmid"]), "backupTime": at, "backupTimeKnown": dated, "backupTimeFormatted": formatted,
		"size": size, "sizeFormatted": bytesText(size), "format": loose.Text(r["format"]), "protected": loose.Truthy(r["protected"]),
		"comment": loose.Text(r["notes"]), "verified": false, "verification": nil,
	}}, kind
}

// localeOf returns the language the user chose for the pages.
func localeOf(r *http.Request) string {
	locale := ""
	for _, c := range r.CookiesNamed("NEXT_LOCALE") {
		locale = c.Value
	}
	return locale
}

// localTime writes a time as toLocaleString does in Node, for the languages
// ProxCenter has.
func localTime(t time.Time, locale string) string {
	half := func(morning, afternoon string) string {
		if t.Hour() < 12 {
			return morning
		}
		return afternoon
	}
	switch locale {
	case "fr":
		return t.Format("02/01/2006 15:04:05")
	case "de":
		return t.Format("2.1.2006, 15:04:05")
	case "es":
		return t.Format("2/1/2006, ") + fmt.Sprintf("%d:%02d:%02d", t.Hour(), t.Minute(), t.Second())
	case "zh-CN":
		return t.Format("2006/1/2 15:04:05")
	case "zh-TW":
		return t.Format("2006/1/2\u2009") + half("上午", "下午") + t.Format("3:04:05")
	case "ko":
		return t.Format("2006. 1. 2. ") + half("오전", "오후") + t.Format(" 3:04:05")
	}
	return t.Format("1/2/2006, 3:04:05 PM")
}
