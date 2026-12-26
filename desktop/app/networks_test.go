package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// What others put aside in the network of a cluster pauses the changes of virtual
// datacenters. The provider sees what it is, and applies it on the page "Networks".
func TestPausedNetworks(t *testing.T) {
	c, fingerprint := connected(t, servertest.Start(t))
	ctx := t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	other, pve := lab.New(t, "a1", nil), lab.New(t, "z1", nil)
	pve.AddNode("z2")
	pve.Shared()
	var cluster string
	for _, v := range []struct {
		name string
		at   *lab.Cluster
	}{{"alpha", other}, {"zeta", pve}} {
		made, err := client.Send[struct{ Data struct{ ID string } }](ctx, c, http.MethodPost, "/api/v1/connections", v.at.Connection(v.name))
		if err != nil {
			t.Fatal(err)
		}
		cluster = made.Data.ID
	}
	if err := c.SaveTenant(ctx, client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	if err := c.SaveVDC(ctx, client.VDC{Tenant: tenantCalled(t, c, "Acme").ID, Cluster: cluster, Name: "Lab", Slug: "lab", Nodes: []string{"z1", "z2"}, Storage: "disks", Edge: "tenant",
		Processors: client.Processors{Mode: "unrestricted", Advanced: true}}); err != nil {
		t.Fatal(err)
	}
	all, err := c.VDCs(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("%+v %v", all, err)
	}
	w := windowOf(t, c, fingerprint)
	its := func() {
		t.Helper()
		w.click("Virtual datacenters")
		w.until("Lab", true)
		w.click("Lab")
		w.click("Details")
		w.click("Its networks")
		w.until("No networks.", true)
	}
	add := func(name string) {
		t.Helper()
		w.click("New network")
		w.fill("Name", name)
		w.click("Make it")
	}
	applied := func() bool { return slices.Contains(pve.Changes(), "PUT /cluster/sdn") }

	its()
	pve.Stage("zones", "late", map[string]any{"type": "simple"})
	pve.Cards("z2", "+iface vmbr7")
	add("web")
	w.until("Network changes are paused", true)
	w.until("Somebody else is changing the network of “zeta”, so nothing was changed.", true)
	w.until("The zone “late” will be made", true)
	w.until("+iface vmbr7", true)
	w.picture("paused")
	w.click("Show its networks")
	w.until("Changes wait", true)
	w.until("zeta", true)
	if w.HasText("alpha") {
		t.Errorf("it shows another cluster: %q", w.Texts())
	}

	w.click("Apply")
	w.until("The network of the node “z2” will be changed", true)
	// Until it is confirmed, somebody changes a zone of the datacenter, and a node
	// says nothing any more.
	pve.Stage("zones", all[0].Zone, map[string]any{"mtu": 1400})
	pve.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if strings.HasSuffix(path, "/nodes/z2/network") {
			return &lab.Trouble{Status: 500, Message: "it hangs"}
		}
		return nil
	}
	applied()
	w.click("Apply it")
	w.until("so nothing was applied", true)
	w.until("It belongs to: virtual datacenter Lab", true)
	w.until("The node “z2” does not say what waits there.", true)
	w.picture("apply-silent")
	if applied() {
		t.Error("applied a list that nobody has seen")
	}
	w.click("Apply it")
	w.until("The nodes load their network", true)
	if !applied() {
		t.Error("not applied")
	}
	pve.Trouble = nil
	w.click("Apply")
	w.until("Every node loads its network again.", true)
	if w.HasText("This becomes real") {
		t.Errorf("nothing waits, and it shows %q", w.Texts())
	}
	w.click("Cancel")
	w.until("Every node loads its network again.", false)

	its()
	add("web")
	w.until("The network “web” is made", true)
	// Somebody else begins between the change and its apply.
	pve.Changed = func(call string) {
		if strings.HasPrefix(call, "POST /cluster/sdn/vnets") {
			pve.Stage("zones", "later", map[string]any{"type": "simple"})
		}
	}
	add("shop")
	w.until("The network “shop” is made, but a cluster does not use it yet", true)
	pve.Changed = nil
	w.click("Close")
	w.until("does not use it yet", false)
	w.until("shop", true)
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}
}

// Each reason why a change does not come to the network of a cluster has its own
// words, and a change that is made in part shows in the list.
func TestPausesSayWhy(t *testing.T) {
	server, db := servertest.StartDB(t)
	var says atomic.Pointer[string] // instead of what the server answers to the next new network
	front := servertest.Front(t, server, func(w http.ResponseWriter, r *http.Request, on http.Handler) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/vnets") {
			if text := says.Swap(nil); text != nil {
				on.ServeHTTP(httptest.NewRecorder(), r)
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, *text)
				return
			}
		}
		on.ServeHTTP(w, r)
	})
	pve := lab.New(t, "z1", nil)
	pve.Shared()
	w, c, cluster := adaOn(t, front, db, pve.Connection("zeta"))
	ctx := t.Context()
	if err := c.SaveTenant(ctx, client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	if err := c.SaveVDC(ctx, client.VDC{Tenant: tenantCalled(t, c, "Acme").ID, Cluster: cluster, Name: "Lab", Slug: "lab", Nodes: []string{"z1"}, Storage: "disks", Edge: "tenant", Processors: client.Processors{Mode: "unrestricted", Advanced: true}}); err != nil {
		t.Fatal(err)
	}
	w.click("Virtual datacenters")
	w.until("Lab", true)
	w.click("Lab")
	w.click("Details")
	w.click("Its networks")
	w.until("No networks.", true)
	add := func(name string) {
		t.Helper()
		w.click("New network")
		w.fill("Name", name)
		w.click("Make it")
		w.until("Network changes are paused", true)
	}

	pve.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if strings.HasSuffix(path, "/cluster/sdn/controllers") {
			return &lab.Trouble{Status: 500, Message: "the disk of the cluster is full"}
		}
		return nil
	}
	add("dark")
	w.until("The cluster “zeta” does not say whether somebody else is changing its network, so nothing was changed.", true)
	w.until("the disk of the cluster is full", true)
	w.picture("paused-dark")
	w.click("Close")
	w.until("Network changes are paused", false)
	w.until("No networks.", true)
	pve.Trouble = nil

	for name, tt := range map[string]struct{ code, text string }{
		"some":  {"NETWORK_PARTLY_CHANGED", "Only some of the virtual datacenters have the change, because the network of “zeta” could not be changed any more."},
		"waits": {"NETWORK_CHANGE_WAITS", "The change is written down, but “zeta” does not use it yet."},
	} {
		text := `{"error":"paused","code":"` + tt.code + `","connectionId":"` + cluster + `","digest":"d","waiting":[{"kind":"zone","id":"late","state":"new"}],"unread":[]}`
		says.Store(&text)
		add(name)
		w.until(tt.text, true)
		w.until("late", true)
		w.picture("paused-" + name)
		w.click("Close")
		w.until("Network changes are paused", false)
		w.exactly(name) // it is there, so the list was read again
	}
	w.tracked()
}
