package app

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

type memoryFile struct{ *bytes.Reader }

func (memoryFile) Close() error { return nil }

func fileOf(name, content string) *File {
	return &File{Name: name, Size: int64(len(content)), Body: memoryFile{bytes.NewReader([]byte(content))}}
}

func TestImagesPage(t *testing.T) {
	w, c, pve, _ := ada(t)
	const task = "UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:imgcopy::root@pam!harness:"
	for call, answer := range map[string]any{
		"GET /storage":                              []any{map[string]any{"storage": "local", "type": "dir", "content": "iso,vztmpl,backup,images,rootdir,import"}},
		"GET /nodes/pve1/storage/local/content":     []any{map[string]any{"volid": "local:import/house.qcow2", "size": 2 << 30, "content": "import", "format": "qcow2"}},
		"POST /nodes/pve1/storage/local/upload":     task,
		"GET /nodes/pve1/tasks/" + task + "/status": map[string]any{"status": "stopped", "exitstatus": "OK"},
		"GET /nodes/pve1/tasks/" + task + "/log":    []any{},
		"PUT /nodes/pve1/qemu/101/config":           nil,
		"PUT /nodes/pve1/qemu/101/resize":           nil,
		"POST /nodes/pve1/qemu/101/status/start":    nil,
	} {
		pve.Answer(call, answer)
	}
	if err := c.SaveTenant(t.Context(), client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	w.click("Images")
	w.until("The list is from", true)
	w.fill("Search images", "Debian 13")
	w.picture("images")
	w.click("Do not check certificates")
	w.until("The checksums of the vendors are still checked", true)
	w.click("Go on")
	w.until("Check certificates again", true)

	// An image from a file: it is sent, and is there afterwards.
	w.app.host.PickFile = func() (*File, error) { return fileOf("house.img", "QFI\xfb and more"), nil }
	w.click("Your own images")
	w.until("No images of your own.", true)
	w.click("Add an image")
	w.until("Address of its checksums", true)
	w.click("Save")
	w.until("Give the image a name.", true)
	w.picture("image-address")
	w.click("From a file of yours")
	w.click("Choose a file")
	w.until("house.img", true)
	w.until("No storage of this node takes", false)
	w.click("Chosen customers")
	w.until("Acme", true)
	w.click("Acme")
	w.picture("image-file")
	pve.Calls()
	w.click("Save")
	w.until("The image “house” is ready to use", true)
	if sent := strings.Join(pve.Calls(), "\n"); !strings.Contains(sent, `filename=\"house.qcow2\"`) {
		t.Errorf("a disk of qcow2 was not sent as one: %s", sent)
	}
	w.click("Refresh")
	w.until("local:import/house.qcow2 on pve1", true)
	w.until("you and chosen customers", true)
	w.picture("own-images")
	w.click("house")
	w.click("Change")
	w.until("Add a copy on another cluster", true)
	w.fill("Version", "7")
	w.picture("image-volume")
	w.click("Save")
	w.until("The image “house” is saved", true)
	if own, err := c.OwnImages(t.Context()); err != nil || len(own) != 1 || own[0].Version != "7" || own[0].Volume != "local:import/house.qcow2" || own[0].Format != "qcow2" || len(own[0].Grants.Tenants) != 1 {
		t.Errorf("stored %+v %v", own, err)
	}

	w.click("Blueprints")
	w.until("No blueprints.", true)
	w.click("New blueprint")
	w.until("A password is never kept here.", true)
	w.fill("Name", "Web server")
	w.until("Reading…", false)
	w.choose("Image", "house")
	w.fill("Network", "vmbr0")
	w.fill("SSH keys", "ssh-ed25519 AAAA ada")
	w.click("Start with UEFI and not with a BIOS")
	w.picture("blueprint")
	w.click("Save")
	w.until("The blueprint “Web server” is saved", true)
	w.until("2 processors, 2 GB, 20 GB", true)
	w.picture("blueprints")
	w.click("Web server")
	w.click("Make guests")
	w.until("Make a guest from “Web server”", true)
	w.until("Reading…", false)
	w.fill("Name", "shop")
	w.until("Choose a storage", false)
	w.picture("deploy")
	w.click("How many")
	w.Type("2") // 12 of them
	w.until("each takes the next address", true)
	w.fill("Address", "10.0.0.250/24")
	w.until("no room for so many", true)
	w.click("More")
	w.until("Keep it running on another node", true)
	w.picture("deploy-more")
	w.click("Cancel")
	w.click("Make guests")
	w.until("Make a guest from “Web server”", true)
	w.until("Reading…", false)
	w.fill("Name", "shop")
	w.until("Choose a storage", false)
	pve.Calls()
	w.click("Make it")
	w.until("“shop” is being made", true)
	w.until("ready", true)
	if sent := strings.Join(pve.Calls(), "\n"); !strings.Contains(sent, "import-from=local:import/house.qcow2") || !strings.Contains(sent, "ovmf") || !strings.Contains(sent, "ssh-ed25519") {
		t.Errorf("sent %s", sent)
	}
	w.click("shop")
	w.click("Details")
	w.until("2 processors, 2 GB memory, 20G disk", true)
	w.picture("deployment")
	w.click("Close")
	w.click("Take out of the list")
	w.until("No guest was made from an image yet.", true)

	w.click("Blueprints")
	w.until("2 processors, 2 GB, 20 GB", true)
	w.click("Web server")
	w.click("Delete")
	w.until("Guests made from it stay.", true)
	w.click("Go on")
	w.until("“Web server” is deleted", true)
	w.click("Your own images")
	w.until("local:import/house.qcow2 on pve1", true)
	w.click("house")
	w.click("Delete")
	w.until("so does its file on a storage", true)
	w.click("Go on")
	w.until("“house” is deleted", true)
	w.until("No images of your own.", true)
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}
}

func TestSeveral(t *testing.T) {
	names := func(address, gateway string, n int) string {
		o := client.Order{Name: "web"}
		o.First.SetAddress(address, gateway)
		all, err := ordersFor(o, n)
		if err != nil {
			return "refused"
		}
		var out []string
		for _, v := range all {
			at, _ := v.First.Address()
			out = append(out, strings.TrimSuffix(v.Name+" "+at, " "))
		}
		return strings.Join(out, ", ")
	}
	for _, c := range []struct {
		address, gateway string
		n                int
		want             string
	}{
		{"", "", 1, "web"},
		{"", "", 2, "web-1, web-2"},
		{"10.0.0.5/24", "10.0.0.6", 3, "web-1 10.0.0.5/24, web-2 10.0.0.7/24, web-3 10.0.0.8/24"},
		{"10.0.0.254/24", "", 3, "refused"},
	} {
		if got := names(c.address, c.gateway, c.n); got != c.want {
			t.Errorf("%s %d: %q, want %q", c.address, c.n, got, c.want)
		}
	}
}

func TestStoredName(t *testing.T) {
	for _, c := range [][3]string{
		{"debian 13.iso", "", "debian_13.iso"}, {"../../etc/x.qcow2", "", "x.qcow2"}, {"disk.img", "QFI\xfb", "disk.qcow2"}, {"disk.IMG", "MBR", "disk.raw"}, {"-rf.iso", "", "rf.iso"},
	} {
		if got := storedName(fileOf(c[0], c[1])); got != c[2] {
			t.Errorf("%s: %s, want %s", c[0], got, c[2])
		}
	}
	f := fileOf("a.img", "QFI\xfbrest")
	storedName(f)
	if _, err := f.Body.Seek(0, io.SeekStart); err != nil {
		t.Error(err)
	}
	if raw, _ := io.ReadAll(f.Body); !slices.Equal(raw, []byte("QFI\xfbrest")) {
		t.Errorf("%q", raw)
	}
}
