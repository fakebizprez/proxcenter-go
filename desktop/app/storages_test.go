package app

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/harness"
)

func TestStoragePage(t *testing.T) {
	w, _, pve, _ := ada(t)
	const task = "UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:download::root@pam!harness:"
	config := map[string]any{"storage": "share", "type": "nfs", "server": "10.0.0.5", "export": "/srv", "path": "/mnt/pve/share", "content": "backup,iso", "nodes": "pve1", "digest": "abc", "bwlimit": "clone=2048"}
	fetched, added, changed := "", url.Values{}, url.Values{}
	resources := append([]any{map[string]any{"type": "storage", "storage": "share", "node": "pve1", "plugintype": "nfs", "shared": 1, "content": "backup,iso", "status": "available", "disk": 90 << 30, "maxdisk": 100 << 30}},
		pve.Data("GET /cluster/resources").([]any)...)
	for call, answer := range map[string]any{
		"POST /storage": harness.PVEReply(func(form url.Values) any {
			added = form
			pve.Answer("GET /cluster/resources", resources)
			pve.Answer("GET /storage", append([]any{config}, pve.Data("GET /storage").([]any)...))
			return map[string]any{"storage": form.Get("storage")}
		}),
		"GET /storage/share":                        config,
		"PUT /storage/share":                        harness.PVEReply(func(form url.Values) any { changed = form; return nil }),
		"DELETE /storage/share":                     nil,
		"GET /nodes/pve1/storage/share/status":      map[string]any{"active": 1, "total": 100 << 30, "used": 90 << 30, "avail": 10 << 30},
		"GET /nodes/pve1/scan/nfs":                  []any{map[string]any{"path": "/srv", "options": "10.0.0.0/24"}, map[string]any{"path": "/home", "options": "*"}},
		"GET /nodes/pve1/aplinfo":                   []any{map[string]any{"template": "debian-13-standard_13.1-2_amd64.tar.zst", "package": "debian-13-standard", "version": "13.1-2", "section": "system", "headline": "Debian 13 (standard)"}},
		"POST /nodes/pve1/aplinfo":                  harness.PVEReply(func(form url.Values) any { fetched = form.Get("template"); return task }),
		"GET /nodes/pve1/tasks/" + task + "/status": map[string]any{"status": "stopped", "exitstatus": "OK"},
		"GET /nodes/pve1/tasks/" + task + "/log":    []any{map[string]any{"n": 1, "t": "download finished"}},
		"GET /nodes/pve1/storage/local/content": []any{
			map[string]any{"volid": "local:iso/debian-13.iso", "content": "iso", "format": "iso", "size": 700 << 20, "ctime": 1766002400},
			map[string]any{"volid": "local:100/vm-100-disk-0.qcow2", "content": "images", "format": "qcow2", "size": 8 << 30, "vmid": 100},
			map[string]any{"volid": "local:555/vm-555-disk-0.qcow2", "content": "images", "format": "qcow2", "size": 8 << 30, "vmid": 555},
			map[string]any{"volid": "local:backup/vzdump-qemu-101-2025_12_17-20_13_20.vma.zst", "content": "backup", "format": "vma.zst", "size": 3 << 30, "vmid": 101, "ctime": 1766002400, "protected": 1, "notes": "weekly"},
		},
		"DELETE /nodes/pve1/storage/local/content/local:iso/debian-13.iso":       nil,
		"DELETE /nodes/pve1/storage/local/content/local:555/vm-555-disk-0.qcow2": nil,
		"GET /cluster/mapping/pci": []any{map[string]any{"id": "gpu", "description": "For the renderer", "map": []any{"node=pve1,path=0000:01:00.0,id=10de:1eb8"}}},
		"GET /cluster/mapping/usb": []any{},
	} {
		pve.Answer(call, answer)
	}

	w.until("1 of 2", true) // a storage can be added once the clusters are read
	// Add one: the node looks which exports the server has.
	w.click("Storage")
	w.until("templates", true)
	w.picture("storages")
	w.click("Add a storage")
	w.fill("Name", "share")
	w.fill("Address of the server", "10.0.0.5")
	w.click("Look what is there")
	w.until("Found", true)
	w.choose("Found", "/srv, 10.0.0.0/24")
	w.click("All nodes, also later ones")
	w.tickBox("pve1")
	w.click("Limits of speed")
	w.Advance(time.Second)
	w.fill("Clones", "2")
	w.picture("storage-form")
	pve.Calls()
	w.click("Save")
	w.until("“share” is added", true)
	for key, want := range map[string]string{"type": "nfs", "server": "10.0.0.5", "export": "/srv", "nodes": "pve1", "bwlimit": "clone=2048"} {
		if added.Get(key) != want {
			t.Errorf("%s: %q, want %q, in %v", key, added.Get(key), want, added)
		}
	}

	// Change it, and take it out while a job uses it.
	w.until("90 GB of 100 GB", true)
	w.click("share")
	w.click("Change")
	w.until("/srv", true)
	w.fill("Options for the mount", "vers=4.2")
	w.overwrite("Clones", "4")
	w.picture("storage-change")
	w.click("Save")
	w.until("“share” is saved", true)
	if changed.Get("options") != "vers=4.2" || changed.Get("bwlimit") != "clone=4096" || changed.Has("server") {
		t.Errorf("changed %v", changed)
	}
	pve.Answer("GET /nodes/pve1/storage/share/content", []any{map[string]any{"volid": "share:101/vm-101-disk-1.raw", "content": "images", "vmid": 101}})
	w.until("90 GB of 100 GB", true)
	w.click("share")
	w.click("Remove")
	w.click("Remove it")
	w.until("It is still used by guests 101.", true)
	pve.Answer("GET /nodes/pve1/storage/share/content", harness.PVERefusal{Status: 500, Message: "storage is not online"})
	w.click("Remove")
	w.click("Remove it")
	w.until("not every node could tell", true)
	w.picture("storage-unsure")
	pve.Calls()
	w.click("Go on")
	w.until("“share” is removed", true)
	if calls := strings.Join(pve.Calls(), "\n"); strings.Count(calls, `"method":"DELETE"`) != 1 {
		t.Errorf("sent %s", calls)
	}

	// A type with other settings.
	w.click("Add a storage")
	for _, kind := range []string{"SMB (Windows share)", "iSCSI", "LVM", "Ceph of another cluster, for disks", "ZFS over iSCSI", "Backup Server", "Folder of the nodes"} {
		w.choose("Type", kind)
		w.picture("storage-" + strings.ToLower(strings.Fields(kind)[0]))
	}
	w.until("Something must be mounted there", true)
	w.click("Back")

	// What is on one.
	w.until("1 GB of 100 GB", true)
	w.click("local")
	w.click("Open")
	w.until("debian-13.iso", true)
	w.picture("storage-contents")
	remove := func(name string) {
		w.click(name)
		w.click("Delete")
		w.fill("Type its name to go on", name)
		w.click("Delete it")
	}
	pve.Calls()
	remove("vm-100-disk-0.qcow2")
	w.until("the disk belongs to the guest", true)
	remove("vm-555-disk-0.qcow2")
	w.until("“vm-555-disk-0.qcow2” is deleted", true)
	remove("debian-13.iso")
	w.until("“debian-13.iso” is deleted", true)
	var gone []string
	for _, call := range pve.Calls() {
		if strings.Contains(call, `"method":"DELETE"`) {
			gone = append(gone, call)
		}
	}
	if len(gone) != 2 || strings.Contains(strings.Join(gone, " "), "vm-100") {
		t.Errorf("deleted %q", gone)
	}
	w.click("vzdump-qemu-101-2025_12_17-20_13_20.vma.zst")
	if v, ok := w.AccessByRole(ui.RoleButton, "Delete"); !ok || !v.Disabled {
		t.Error("a protected backup can be deleted")
	}
	w.click("Get a template")
	w.until("Debian 13 (standard)", true)
	w.click("debian-13-standard")
	w.picture("storage-templates")
	w.click("Download")
	w.until("download finished", true)
	if fetched != "debian-13-standard_13.1-2_amd64.tar.zst" {
		t.Errorf("fetched %q", fetched)
	}
	w.click("Close")
	w.click("Download from an address")
	w.fill("Address", "https://example.com/a/tool.exe?x=1")
	w.until("Empty means tool.exe", true)
	w.fill("Name on the storage", "tool.iso")
	w.picture("storage-download")
	w.click("Cancel")
	w.click("Back")

	w.click("Devices")
	w.until("pve1: 0000:01:00.0", true)
	w.picture("storage-devices")
	if n := w.Untracked(); len(n) != 0 {
		t.Errorf("%d values are read only once: %v", len(n), n)
	}
}

// tick clicks a check box, also when something else has the same name.
func (w *window) tickBox(name string) {
	w.t.Helper()
	v, ok := w.AccessByRole(ui.RoleCheckBox, name)
	if !ok {
		w.t.Fatalf("no check box %q, it shows %q", name, w.Texts())
	}
	w.ClickAt(ui.Point{X: v.Bounds.X + v.Bounds.W/2, Y: v.Bounds.Y + v.Bounds.H/2})
}
