package app

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// Each dialog that makes something which could be there twice makes it once,
// although answers get lost.
func TestDialogsMakeOnce(t *testing.T) {
	way := servertest.NewShaky(t, servertest.Start(t))
	c, fingerprint := connected(t, way.Server)
	ctx := t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	pve := lab.New(t, "pve1", map[string]*lab.Vault{"vault": {}})
	pve.Put(100, lab.Guest{Kind: "qemu", Status: "running", Config: map[string]any{"name": "web", "memory": 1024, "scsi0": "disks:vm-100-disk-0,size=4G"}})
	pve.Library("files", "import/house.qcow2")
	made, err := client.Send[struct{ Data struct{ ID string } }](ctx, c, http.MethodPost, "/api/v1/connections", pve.Connection("lab"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SaveImage(ctx, client.OwnImage{Name: "House", Vendor: "us", Version: "1", Arch: "amd64", Format: "qcow2", Source: client.FromVolume, Volume: "files:import/house.qcow2", Cluster: made.Data.ID, Node: "pve1",
		Disk: "4G", LeastMemory: 512, Memory: 512, LeastCores: 1, Cores: 1, OSType: "l26"}); err != nil {
		t.Fatal(err)
	}
	w := windowOf(t, c, fingerprint)
	w.until("1 of 1", true)

	keys := map[string]bool{}
	// check looks at the requests since the answers got lost, and at the guests there
	// are.
	check := func(what string, requests int, guests ...int) {
		t.Helper()
		sent := way.Sent()
		if once := slices.Compact(slices.Clone(sent)); len(sent) != requests || len(once) == 0 {
			t.Errorf("%s: %d requests: %q", what, len(sent), sent)
		} else {
			for _, s := range once {
				key, _, _ := strings.Cut(s, " ")
				if key == "" || keys[key] {
					t.Errorf("%s: the key %q is old or none", what, key)
				}
				keys[key] = true
			}
		}
		// One from an image is made after the answer.
		for end := time.Now().Add(20 * time.Second); !slices.Equal(pve.Numbers(), guests); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: the guests are %v, want %v", what, pve.Numbers(), guests)
			}
		}
	}
	fresh := func(name string) {
		t.Helper()
		w.click("New guest")
		w.until("Storage of the disk", true)
		w.until("Reading…", false)
		w.fill("Name", name)
		w.until("The name can have", false)
		w.click("Create")
	}

	w.click("Guests")
	w.until("web", true)
	// A proxy says so. When a connection breaks, Go itself may send the request
	// again with its key, and nobody hears about it.
	way.Loses("/guests/qemu/pve1", 2, true)
	fresh("one")
	w.until("No answer yet about guest 101 “one”", true)
	w.picture("asks-again")
	w.until("“one” is being made", true)
	check("a new guest", 3, 100, 101)
	way.Loses("/guests/qemu/pve1", 0, false)
	fresh("two")
	w.until("“two” is being made", true)
	check("another one", 1, 100, 101, 102)

	way.Loses("/clone", 1, false)
	w.until("web", true)
	w.click("web")
	w.click("Details")
	w.click("Copy")
	w.until("Name of the copy", true)
	w.click("Copy it")
	w.until("“web-copy” is being made", true)
	check("a copy", 2, 100, 101, 102, 103)
	w.click("Back")

	w.click("Images")
	w.until("Debian", true)
	w.fill("Search images", "House")
	w.until("Debian", false)
	w.click("House")
	way.Loses("/templates/deploy", 1, false)
	w.click("Make a guest")
	w.until("Reading…", false)
	w.fill("Name", "shop")
	w.until("Choose a storage", false)
	w.overwrite("How many", "2")
	w.fill("SSH keys", "ssh-ed25519 AAAA ada")
	w.until("Give a password", false)
	w.click("Make it")
	w.until("2 guests are being made", true)
	check("two from an image", 3, 100, 101, 102, 103, 104, 105)

	w.click("Backup jobs")
	w.until("Reading…", false)
	way.Loses("/backup-jobs", 1, true)
	w.click("New job")
	w.until("Choose a storage.", false)
	w.fill("Comment", "Nightly")
	w.click("Save")
	w.until("The backup job is saved", true)
	check("a backup job", 2, 100, 101, 102, 103, 104, 105)
	if jobs, _, err := c.Jobs(ctx); err != nil || len(jobs) != 1 || jobs[0].Comment != "Nightly" {
		t.Errorf("the backup jobs are %+v %v", jobs, err)
	}

	// When nobody knows, a person has to look. The message stays until somebody has
	// read it, and what is there shows.
	w.click("Guests")
	w.click("Refresh")
	w.until("shop-2", true)
	way.Loses("/guests/qemu/pve1", 0, false)
	var broken atomic.Bool
	pve.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == http.MethodPost && strings.HasSuffix(path, "/nodes/pve1/qemu") && !broken.Swap(true) {
			return &lab.Trouble{Lost: true}
		}
		return nil
	}
	fresh("six")
	w.until("Nobody knows whether guest 106 “six” was made. Look whether it is there before you make it again.", true)
	w.picture("nobody-knows")
	check("nobody knows", 1, 100, 101, 102, 103, 104, 105, 106)
	w.Advance(time.Minute)
	w.until("Nobody knows whether guest 106", true)
	w.click("Close")
	w.until("Nobody knows whether guest 106", false)
	w.until("six", true)
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}
}
