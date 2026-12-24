package nodes

import (
	"cmp"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// storageGrants returns the storages of a connection on which the caller holds
// a permission, or all. A grant on a node or a guest names no storage.
func storageGrants(c *api.Call, permission, connection string) (names tenant.Set, all bool, err error) {
	if c.Caller.Kind == principal.Token {
		return nil, true, nil
	}
	g, err := c.Grants()
	if err != nil {
		return nil, false, err
	}
	names = tenant.Set{}
	for _, s := range g.ScopesFor(permission) {
		switch {
		case s.Type == authz.ScopeGlobal, s.Type == authz.ScopeConnection && s.Target == connection:
			return nil, true, nil
		case s.Type == authz.ScopeStorage:
			if name, ok := strings.CutPrefix(s.Target, connection+":"); ok {
				names[name] = struct{}{}
			}
		}
	}
	return names, false, nil
}

// contentTypes splits a list such as "images, rootdir".
func contentTypes(v any) []string {
	s, _ := v.(string)
	out := strings.Split(s, ",")
	for i := range out {
		out[i] = strings.TrimSpace(out[i])
	}
	return out
}

func storages(c *api.Call) error {
	id, node, wanted := c.Param("id"), c.Param("node"), c.R.URL.Query().Get("content")
	on := authz.Node(id, node)
	denied := c.Can("connection.view", on)
	if denied != nil {
		// Someone who may only see guests still picks an image for one.
		if !refused(denied) || wanted != "iso" {
			return denied
		}
		denied = c.Can("vm.view", on)
		if denied != nil && !refused(denied) {
			return denied
		}
	}
	mask, masked, err := storageView(c)
	if err != nil {
		return err
	}
	mine := mask.On(id)
	if masked && wanted == "iso" {
		if len(mine.Storages) == 0 {
			return api.Refuse(http.StatusForbidden, "Storage not accessible")
		}
		if len(mine.Nodes) > 0 && !mine.Nodes.Has(node) {
			return api.Refuse(http.StatusForbidden, "Node not accessible")
		}
	}
	r, err := open(c)
	if err != nil {
		return err
	}
	if denied != nil {
		nodes, _, err := r.guestNodes("vm.view")
		if err != nil {
			return err
		}
		if !nodes.Has(node) {
			return denied
		}
	}

	found, err := fetch[any](r, proxmox.Request{Path: r.at("/storage"), Slow: true})
	if err != nil {
		return err
	}
	backups, anywhere, err := storageGrants(c, "vm.backup", id)
	if err != nil {
		return err
	}
	uploads, uploadsAnywhere, err := storageGrants(c, "storage.upload", id)
	if err != nil {
		return err
	}
	// Without the settings, only the usual disk formats are offered.
	settings := map[string]Row{}
	configs, _ := fetch[any](r, proxmox.Request{Path: "/storage", Slow: true})
	for _, s := range rows(configs) {
		name, _ := s["storage"].(string)
		settings[name] = s
	}

	out := []Row{}
	for _, s := range rows(found) {
		name, _ := s["storage"].(string)
		switch {
		case wanted != "" && !slices.Contains(contentTypes(s["content"]), wanted),
			wanted == "backup" && !anywhere && !backups.Has(name),
			masked && !mine.Storages.Has(name),
			masked && mine.LibraryOnly(name) && !slices.Contains(contentTypes(wanted), "iso"),
			masked && wanted == "backup" && s["type"] != "pbs":
			continue
		}
		s["formats"], s["defaultFormat"] = diskFormats(s["type"], settings[name])
		upload := uploadsAnywhere || uploads.Has(name)
		if masked {
			upload = upload && (mine.UploadLibraries.Has(name) || mine.Writable.Has(name) && !loose.Truthy(s["shared"]))
			s = tenant.ViewStorage(s)
			if p, ok := mine.Policies[name]; ok {
				s["policy"] = map[string]any{"name": p.Name, "iopsRd": p.IOPSRd, "iopsWr": p.IOPSWr, "mbpsRd": p.MBpsRd, "mbpsWr": p.MBpsWr}
			}
		}
		s["tenantCanUpload"] = upload
		out = append(out, s)
	}
	return r.data(out)
}

// storageView returns the vDCs that limit a list of storages: those of the
// caller's tenant, or of the tenant whose vDC an administrator of the provider
// names with targetVdcId.
func storageView(c *api.Call) (scope *tenant.Scope, masked bool, err error) {
	target := c.R.URL.Query().Get("targetVdcId")
	var infra tenant.Infra
	if target == "" {
		infra, err = c.Tenants.CallerInfra(c.Context(), c.TenantCaller(), tenant.Chosen(c.R))
	} else {
		if c.Caller.Tenant != authz.DefaultTenant || c.Caller.Kind != principal.Session {
			return nil, false, api.Refuse(http.StatusForbidden, "Only a provider administrator can target a tenant vDC.")
		}
		if err := c.CanGlobally("admin.settings"); err != nil {
			return nil, false, err
		}
		var owner, connection string
		if owner, connection, err = targetVDC(c, target); err != nil {
			return nil, false, err
		}
		if connection != c.Param("id") {
			return nil, false, api.Refuse(http.StatusBadRequest, "The target vDC is not on this connection.")
		}
		infra, err = c.Tenants.Infra(c.Context(), owner, "")
	}
	if err != nil {
		return nil, false, err
	}
	scope, masked = infra.Mask()
	if target != "" && !masked {
		return nil, false, api.Refuse(http.StatusInternalServerError, "Tenant vDC scope not resolved")
	}
	return scope, masked, nil
}

func targetVDC(c *api.Call, id string) (owner, connection string, err error) {
	rows, err := c.DB.Query(c.Context(), `SELECT v.tenant_id, v.connection_id FROM vdcs v JOIN tenants t ON t.id = v.tenant_id
		WHERE v.id = $1 AND v.enabled AND t.enabled AND t.id <> $2`, id, authz.DefaultTenant)
	if err != nil {
		return "", "", err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return "", "", err
		}
		return "", "", api.Refuse(http.StatusNotFound, "This vDC does not exist or is disabled.")
	}
	err = rows.Scan(&owner, &connection)
	return owner, connection, err
}

// diskFormats lists the formats a VM disk can have on a storage. Containers have
// more.
func diskFormats(kind any, settings Row) (formats []string, preferred string) {
	switch kind {
	case "lvm":
		if chain := settings["snapshot-as-volume-chain"]; chain == 1.0 || chain == "1" || chain == true {
			return []string{"raw", "qcow2"}, "qcow2"
		}
	case "dir", "nfs", "cifs":
		formats = []string{"raw", "qcow2", "vmdk"}
		if f, _ := settings["format"].(string); slices.Contains(formats, f) {
			return formats, f
		}
		return formats, "raw"
	}
	return []string{"raw"}, "raw"
}

func content(c *api.Call) error {
	id, storage := c.Param("id"), c.Param("storage")
	denied := c.Can("storage.content", authz.Storage(id, storage))
	if denied != nil && !refused(denied) {
		return denied
	}
	infra, err := c.Tenants.CallerInfra(c.Context(), c.TenantCaller(), tenant.Chosen(c.R))
	if err != nil {
		return err
	}
	mask, masked := infra.Mask()
	mine := mask.On(id)
	var (
		slug  string
		slugs []string
	)
	if masked {
		if !mine.Storages.Has(storage) {
			return cmp.Or(denied, api.Refuse(http.StatusForbidden, "Storage not accessible"))
		}
		if len(mine.Nodes) > 0 && !mine.Nodes.Has(c.Param("node")) {
			return cmp.Or(denied, api.Refuse(http.StatusForbidden, "Node not accessible"))
		}
		if slug, slugs, err = c.Tenants.Slugs(c.Context(), c.Caller.Tenant); err != nil {
			return err
		}
	}
	r, err := open(c)
	if err == nil && denied != nil {
		err = r.asGuestOwner("storage.content", denied)
	}
	if err != nil {
		return err
	}
	path := r.at("/storage/" + proxmox.Escape(storage) + "/content")
	if kind := c.R.URL.Query().Get("content"); kind != "" {
		path += "?content=" + proxmox.Escape(kind)
	}
	found, err := fetch[any](r, proxmox.Request{Path: path, Timeout: 30 * time.Second})
	if err != nil {
		return err
	}
	all := list(found)
	if masked {
		// Several tenants can share a storage. Node shows each the disks and backups
		// of all.
		ofGuest := func(v any) bool {
			row, _ := v.(Row)
			kind, _ := row["content"].(string)
			return kind != "iso" && kind != "import" && (row["vmid"] != nil || kind == "images" || kind == "rootdir" || kind == "backup")
		}
		var guests tenant.VisibleGuests
		if slices.ContainsFunc(all, ofGuest) {
			if guests, err = infra.VisibleGuests(c.Context(), c.Clusters(), id); err != nil {
				return err
			}
		}
		all = slices.DeleteFunc(all, func(v any) bool {
			row, _ := v.(Row)
			kind, _ := row["content"].(string)
			if kind != "iso" && mine.LibraryOnly(storage) {
				return true
			}
			if kind != "iso" && kind != "import" {
				return ofGuest(v) && !guests.Has("", text(row["vmid"]))
			}
			volume, _ := row["volid"].(string)
			slash := strings.LastIndexByte(volume, '/')
			if slash < 0 {
				return true
			}
			owner, uploaded := tenant.FileOwner(volume[slash+1:], slugs)
			if owner != "" {
				return owner != slug
			}
			return uploaded || !mine.Libraries.Has(storage)
		})
	}
	return r.data(all)
}

var volumePath = regexp.MustCompile(`(?s)^[^:]+:([^/]+)/(.+)$`)

// deleteWait is how long Proxmox itself waits for the deletion before it answers
// with a task.
const deleteWait = "20"

func deleteContent(c *api.Call) error {
	id, node, storage, volume := c.Param("id"), c.Param("node"), c.Param("storage"), c.Param("volid")
	if err := c.Can("storage.delete", authz.Storage(id, storage)); err != nil {
		return err
	}
	kind, file := "", ""
	if m := volumePath.FindStringSubmatch(volume); m != nil {
		kind, file = m[1], m[2]
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	if err := c.Tenants.CheckStorageWrite(c.Context(), c.Clusters(), infra, c.Caller.Tenant, id, storage, tenant.Upload{Filename: file}); err != nil {
		return err
	}
	r, err := open(c)
	if err != nil {
		return err
	}
	if err := inMask(infra, id, node); err != nil {
		return err
	}
	if _, masked := infra.Mask(); masked {
		if err := r.ownsVolume(infra, storage, volume, kind, file); err != nil {
			return err
		}
	}
	result, err := fetch[any](r, proxmox.Request{Method: http.MethodDelete, Timeout: 30 * time.Second,
		Path: r.at("/storage/" + proxmox.Escape(storage) + "/content/" + proxmox.Escape(volume) + "?delay=" + deleteWait)})
	if err != nil {
		if text, ok := words(err); ok {
			return api.Refuse(http.StatusInternalServerError, ErrorText(text))
		}
		return err
	}
	details, answer := map[string]any{"node": node, "connectionId": id, "volid": volume}, map[string]any{"success": true}
	if task, _ := result.(string); task != "" {
		details["upid"], answer["upid"], answer["pending"] = task, task, true
	}
	r.recorded("delete", storage, details)
	return c.JSON(http.StatusOK, answer)
}

// inMask refuses an IaaS tenant a node that is not in its vDC.
func inMask(infra tenant.Infra, connection, node string) error {
	if mask, masked := infra.Mask(); masked && !mask.On(connection).Nodes.Has(node) {
		return api.Refuse(http.StatusForbidden, "Node not accessible")
	}
	return nil
}

// ownsVolume refuses an IaaS tenant a volume of someone else. The name of a file
// tells who uploaded it. A disk or a backup belongs to a guest.
func (r *request) ownsVolume(infra tenant.Infra, storage, volume, kind, file string) error {
	denied := api.Refuse(http.StatusForbidden, "Volume not accessible")
	if kind == "iso" || kind == "import" {
		mine, all, err := r.Tenants.Slugs(r.Context(), r.Caller.Tenant)
		if err != nil {
			return err
		}
		if owner, _ := tenant.FileOwner(file, all); owner == "" || owner != mine {
			return denied
		}
		return nil
	}
	found, err := fetch[any](r, proxmox.Request{Path: r.at("/storage/" + proxmox.Escape(storage) + "/content"), Timeout: 30 * time.Second})
	if err != nil {
		return err
	}
	for _, v := range rows(found) {
		if v["volid"] != volume || v["vmid"] == nil {
			continue
		}
		err := infra.CheckGuests(r.Context(), r.Clusters(), tenant.GuestCheck{Connection: r.id, AnyType: true, AnyNode: true, VMIDs: []string{text(v["vmid"])}})
		if status := statusOf(err); status == http.StatusNotFound || status == http.StatusForbidden {
			return denied
		}
		return err
	}
	return denied
}

// recorded writes the row of a change to a storage in place of the usual one.
func (r *request) recorded(action, storage string, details map[string]any) {
	recorded(r.Call, audit.Entry{Action: action, Category: "storage", ResourceType: "storage", ResourceID: storage, Details: details})
}

func recorded(c *api.Call, e audit.Entry) {
	if _, err := c.Audit.Record(c.Context(), e); err != nil {
		c.Log.Error("cannot write the audit log", "action", e.Action, "error", err)
	}
}

// ErrorText is the part of an error of Proxmox a user can read: the fields it
// refuses, or its message without the place in its source.
func ErrorText(raw string) string {
	text := pveBody(raw)
	if text == "" {
		return raw
	}
	if fields, message, ok := pveAnswer(text); ok {
		if len(fields) > 0 {
			parts := make([]string, len(fields))
			for i, f := range fields {
				parts[i] = f[0] + ": " + strings.TrimSpace(f[1])
			}
			text = strings.Join(parts, "; ")
		} else if m := strings.TrimSpace(message); m != "" {
			text = m
		}
	}
	if at := strings.LastIndex(text, " at /usr/share/perl5/"); at > 0 && perlLine.MatchString(text) {
		dot := ""
		if strings.HasSuffix(text, ".") {
			dot = "."
		}
		text = text[:at] + dot
	}
	return text
}

var (
	perlLine  = regexp.MustCompile(`line \d+\.?$`)
	pveFailed = regexp.MustCompile(`(?s)^PVE \d+ [^:]*: (.*)$`)
)

// pveBody returns what Proxmox answered, from the text of an error about it.
func pveBody(raw string) string {
	if m := pveFailed.FindStringSubmatch(raw); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// pveAnswer reads the message and the refused fields in an error of Proxmox.
func pveAnswer(body string) (fields [][2]string, message string, ok bool) {
	var answer struct {
		Errors  json.RawMessage
		Message any
	}
	if json.Unmarshal([]byte(body), &answer) != nil {
		return nil, "", false
	}
	message, _ = answer.Message.(string)
	d := json.NewDecoder(strings.NewReader(string(answer.Errors)))
	if t, _ := d.Token(); t != json.Delim('{') {
		return nil, message, true
	}
	for d.More() { // in the order Proxmox wrote them
		key, _ := d.Token()
		var value any
		if d.Decode(&value) != nil {
			break
		}
		name, _ := key.(string)
		fields = append(fields, [2]string{name, text(value)})
	}
	return fields, message, true
}
