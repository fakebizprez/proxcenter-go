package lab

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// A machine joins a pool, starts as a copy of an image, and takes the number that
// was offered.
func TestImageIntoAPool(t *testing.T) {
	c := New(t, "pve1", nil)
	c.Put(100, Guest{Kind: "qemu", Config: obj{"name": "web", "cores": 2, "memory": "4096", "scsi0": "disks:vm-100-disk-0,size=20G"}})
	c.Put(102, Guest{Kind: "qemu", Config: obj{"name": "other"}})
	c.Pool("acme", 100)
	c.Library("files", "import/debian.qcow2", "iso/setup.iso")

	if got := does(t, c, "GET", "/cluster/nextid"); got != "101" {
		t.Errorf("the next number is %v", got)
	}
	refuses(t, c, 400, "already in use", "GET", "/cluster/nextid", "vmid", "102")
	refuses(t, c, 500, "pool 'beta' does not exist", "GET", "/pools/beta")

	const from = "files:import/debian.qcow2"
	refuses(t, c, 500, "does not exist", "POST", "/nodes/pve1/qemu", "vmid", "101", "scsi0", "disks:0,import-from=files:import/none.qcow2")
	does(t, c, "POST", "/nodes/pve1/qemu", "vmid", "101", "name", "new", "cores", "1", "memory", "1024", "scsi0", "disks:0,import-from="+from, "ide2", "disks:cloudinit", "pool", "acme")
	if g := c.Guest(101); g == nil || g.Config["scsi0"] != "disks:vm-101-disk-0,size=2G" {
		t.Fatalf("the new machine is %v", g)
	}
	does(t, c, "PUT", "/nodes/pve1/qemu/101/resize", "disk", "scsi0", "size", "20G")
	if g := c.Guest(101); g.Config["scsi0"] != "disks:vm-101-disk-0,size=20G" {
		t.Errorf("after it has grown it is %v", g)
	}
	refuses(t, c, 500, "shrinking disks is not supported", "PUT", "/nodes/pve1/qemu/101/resize", "disk", "scsi0", "size", "10G")

	var members []string
	for _, m := range does(t, c, "GET", "/pools/acme").(obj)["members"].([]any) {
		m := m.(obj)
		members = append(members, strings.Join([]string{m["name"].(string), m["node"].(string)}, "@"))
		if m["vmid"] == 100.0 && (m["maxcpu"] != 2.0 || m["maxmem"] != float64(4<<30) || m["maxdisk"] != float64(20<<30)) {
			t.Errorf("what web holds is %v", m)
		}
	}
	if !slices.Equal(members, []string{"web@pve1", "new@pve1"}) {
		t.Errorf("the pool has %q", members)
	}
	for _, row := range does(t, c, "GET", "/cluster/resources", "type", "vm").([]any) {
		if row := row.(obj); (row["pool"] == "acme") != (row["vmid"] != 102.0) {
			t.Errorf("the list has %v", row)
		}
	}

	files := func(kind string) (out []string) {
		for _, v := range does(t, c, "GET", "/nodes/pve1/storage/files/content", "content", kind).([]any) {
			out = append(out, v.(obj)["volid"].(string))
		}
		return out
	}
	does(t, c, "POST", "/nodes/pve1/storage/files/download-url", "url", "https://images.example.test/a", "content", "import", "filename", "a.qcow2")
	if got := files("import"); !slices.Equal(got, []string{from, "files:import/a.qcow2"}) {
		t.Errorf("the images are %q", got)
	}
	if got := files("iso"); !slices.Equal(got, []string{"files:iso/setup.iso"}) {
		t.Errorf("the discs are %q", got)
	}

	// Proxmox takes JSON as well.
	r, err := http.NewRequestWithContext(t.Context(), "POST", c.URL+"/api2/json/nodes/pve1/qemu", strings.NewReader(`{"vmid": 104, "name": "json", "cores": 3, "start": 1, "scsi0": "disks:8"}`))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "PVEAPIToken="+Token)
	w := httptest.NewRecorder()
	if c.ServeHTTP(w, r); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if g := c.Guest(104); g == nil || g.Status != "running" || g.Config["cores"] != "3" || g.Config["scsi0"] != "disks:vm-104-disk-0,size=8G" {
		t.Errorf("made from JSON it is %v", g)
	}

	// A copy that could not be made is not in the pool.
	c.Trouble = func(method, path string, _ url.Values) *Trouble {
		if method == "POST" && strings.HasSuffix(path, "/qemu") {
			return &Trouble{Exit: "no space left"}
		}
		return nil
	}
	does(t, c, "POST", "/nodes/pve1/qemu", "vmid", "103", "scsi0", "disks:0,import-from="+from, "pool", "acme")
	if n := len(does(t, c, "GET", "/pools/acme").(obj)["members"].([]any)); n != 2 || c.Guest(103) != nil {
		t.Errorf("%d members", n)
	}
}
