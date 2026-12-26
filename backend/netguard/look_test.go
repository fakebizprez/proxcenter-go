package netguard

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

type row = map[string]any

func load(t *testing.T, k *api.Kit, id string) proxmox.Connection {
	t.Helper()
	conn, err := k.Loader.PVE(t.Context(), proxmox.System("default"), id)
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// stage is a server with a cluster of two nodes that has a zone and a network.
func stage(t *testing.T) (*Guard, *lab.Cluster, proxmox.Connection) {
	t.Helper()
	k := apitest.New(t)
	c := lab.New(t, "pve1", nil)
	c.AddNode("pve2")
	c.Stage("zones", "lab", row{"type": "vxlan", "peers": "10.0.0.1"})
	c.Stage("vnets", "web", row{"type": "vnet", "zone": "lab", "tag": 10})
	c.Settle()
	apitest.Connect(t, k, "c", c.URL, lab.Token)
	return Of(k), c, load(t, k, "c")
}

func (g *Guard) see(t *testing.T, conn proxmox.Connection) Look {
	t.Helper()
	l, err := g.Look(t.Context(), conn)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// brief writes changes as short texts.
func brief(all []Change) []string {
	out := []string{}
	for _, c := range all {
		text := c.Kind + " " + c.ID
		if c.In != nil {
			text += " in " + *c.In
		}
		text += " " + c.State
		for _, f := range c.Fields {
			end := func(v *string) string {
				if v == nil {
					return "-"
				}
				return *v
			}
			text += " " + f.Name + ":" + end(f.From) + ">" + end(f.To)
		}
		out = append(out, text)
	}
	return out
}

func TestLook(t *testing.T) {
	g, c, conn := stage(t)
	expect := func(what string, want ...string) Look {
		t.Helper()
		l := g.see(t, conn)
		if got := brief(l.Waiting); !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", what, got, want)
		}
		if len(l.Ours) != 0 || (l.Digest == "") != (len(want)+len(l.Unread) == 0) {
			t.Errorf("%s: ours %v, digest %q", what, l.Ours, l.Digest)
		}
		return l
	}
	expect("nothing waits")

	c.Stage("zones", "lab", row{"mtu": "1400", "peers": nil})
	c.Stage("zones", "new", row{"type": "simple"})
	c.Stage("vnets", "web", nil)
	c.Stage("vnets", "two", row{"type": "vnet", "zone": "new"})
	c.Stage("subnets", "new-10.0.0.0-24", row{"type": "subnet", "vnet": "two", "gateway": "10.0.0.1"})
	c.Stage("controllers", "ec1", row{"type": "evpn", "asn": 65000})
	c.Stage("fabrics", "f1", row{"id": "f1", "protocol": "ospf"})
	c.Stage("nodes", "f1_pve1", row{"fabric_id": "f1", "node_id": "pve1", "interfaces": []any{"name=eth0", "name=eth1"}})
	c.Stage("prefix-lists", "pl", row{"id": "pl", "entries": []any{"action=permit"}})
	c.Stage("route-maps", "rm_10", row{"route-map-id": "rm", "order": 10, "action": "permit"})
	c.Cards("pve2", "+auto vmbr7")
	all := []string{
		"zone lab changed mtu:->1400 peers:10.0.0.1>-", "zone new new type:->simple", "vnet two new type:->vnet zone:->new", "vnet web deleted",
		"subnet new-10.0.0.0-24 in two new gateway:->10.0.0.1 type:->subnet", "controller ec1 new asn:->65000 type:->evpn", "fabric f1 new protocol:->ospf",
		`fabricNode pve1 in f1 new interfaces:->["name=eth0","name=eth1"]`, `prefixList pl new entries:->["action=permit"]`, "routeMap rm_10 new action:->permit", "node pve2 changed",
	}
	l := expect("every kind", all...)
	if diff := l.Waiting[len(l.Waiting)-1].Diff; !strings.Contains(diff, "+auto vmbr7") {
		t.Errorf("the changes of a node: %q", diff)
	}
	if again := g.see(t, conn); again.Digest != l.Digest {
		t.Error("the same list has another digest")
	}
	c.Stage("prefix-lists", "pl", row{"entries": []any{"action=deny"}})
	if again := g.see(t, conn); again.Digest == l.Digest {
		t.Error("another change has the same digest")
	}
	c.Stage("prefix-lists", "pl", row{"entries": []any{"action=permit"}})
	c.Cards("pve2", "+auto vmbr8")
	if again := g.see(t, conn); again.Digest == l.Digest {
		t.Error("another change of a node has the same digest")
	}

	c.Lacks("fabrics", "prefix-lists", "route-maps")
	expect("an older version", slices.Concat(all[:6], all[10:])...)
	c.Settle()
	expect("applied")

	// A node that is off gets no apply, and one that does not answer may.
	c.Cards("pve2", "+auto vmbr7")
	c.Power("pve2", false)
	asked := 0
	c.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if path == "/nodes/pve2/network" {
			asked++
			return &lab.Trouble{Status: 596, Message: "Connection timed out"}
		}
		return nil
	}
	if l := expect("a node that is off"); asked != 0 || len(l.Unread) != 0 {
		t.Errorf("it was asked %d times, unread: %v", asked, l.Unread)
	}
	c.Power("pve2", true)
	if l := expect("a node that does not answer"); !slices.Equal(l.Unread, []string{"pve2"}) || l.Digest == "" {
		t.Errorf("unread: %v, digest %q", l.Unread, l.Digest)
	}

	// Nobody knows what waits when a list cannot be read.
	for _, path := range []string{"/cluster/sdn/zones", "/cluster/sdn/vnets", "/cluster/sdn/vnets/two/subnets", "/cluster/sdn/controllers", "/cluster/sdn/fabrics/all", "/cluster/sdn/prefix-lists", "/cluster/sdn/route-maps/entries", "/nodes"} {
		for _, trouble := range []lab.Trouble{{Status: 500, Message: "got timeout"}, {Status: 403, Message: "Permission check failed"}, {Away: true}} {
			c.Trouble = func(_, at string, _ url.Values) *lab.Trouble {
				if at == path {
					return &trouble
				}
				return nil
			}
			if l, err := g.Look(t.Context(), conn); err == nil {
				t.Errorf("%s with %+v: %+v", path, trouble, l)
			}
		}
	}
}

// Asking every node takes a while. What somebody puts aside meanwhile is found.
func TestLookEndsWithTheLists(t *testing.T) {
	g, c, conn := stage(t)
	once := false
	c.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if path == "/nodes/pve2/network" && !once {
			once = true
			c.Stage("zones", "late", row{"type": "simple"})
			c.Stage("vnets", "two", row{"type": "vnet", "zone": "late"})
			c.Stage("subnets", "late-10.0.0.0-24", row{"type": "subnet", "vnet": "two"})
			c.Stage("fabrics", "f1", row{"id": "f1", "protocol": "ospf"})
		}
		return nil
	}
	want := []string{"zone late new type:->simple", "vnet two new type:->vnet zone:->late", "subnet late-10.0.0.0-24 in two new type:->subnet", "fabric f1 new protocol:->ospf"}
	if got := brief(g.see(t, conn).Waiting); !slices.Equal(got, want) {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

// answers is a Proxmox that says the same to everybody.
type answers struct {
	mu   sync.Mutex
	body map[string]string // by path, "" for the rest
	most int
	now  int
}

func (a *answers) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.now++
	a.most = max(a.most, a.now)
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	body, known := a.body[path]
	if !known {
		body = a.body[""]
	}
	a.mu.Unlock()
	if status, text, refused := strings.Cut(body, "!"); refused {
		w.WriteHeader(map[string]int{"500": 500, "400": 400}[status])
		body = text
	}
	_, _ = io.WriteString(w, body)
	a.mu.Lock()
	a.now--
	a.mu.Unlock()
}

func fixed(t *testing.T) (*Guard, *answers, proxmox.Connection) {
	t.Helper()
	k, a := apitest.New(t), &answers{body: map[string]string{"": `{"data":null}`}}
	s := httptest.NewServer(a)
	t.Cleanup(s.Close)
	apitest.Connect(t, k, "c", s.URL, "root@pam!t=x")
	return Of(k), a, load(t, k, "c")
}

func TestLookAtNothing(t *testing.T) {
	g, a, conn := fixed(t)
	for _, body := range []string{`{"data":null}`, `{"data":[]}`, `{}`} {
		a.body[""] = body
		if l := g.see(t, conn); len(l.Waiting)+len(l.Ours)+len(l.Unread) != 0 || l.Digest != "" {
			t.Errorf("%s: %+v", body, l)
		}
	}
	for _, body := range []string{`{"data":"x"}`, `{"data":{"zones":[]}}`, `{"data":["x"]}`} {
		a.body["/cluster/sdn/zones"] = body
		if l, err := g.Look(t.Context(), conn); err == nil {
			t.Errorf("%s is a list of zones: %+v", body, l)
		}
	}
	raw, err := json.Marshal(Look{Waiting: []Change{}, Ours: []Change{}, Unread: []string{}})
	if err != nil || string(raw) != `{"waiting":[],"ours":[],"unread":[],"digest":""}` {
		t.Errorf("%s, %v", raw, err)
	}
}

// Perl writes the keys of a hash in another order each time.
func TestDigestOrder(t *testing.T) {
	g, a, conn := fixed(t)
	a.body["/cluster/sdn/zones"] = `{"data":[{"zone":"a","state":"new","pending":{"nodes":"pve1,pve2","mtu":1400}},{"zone":"b","state":"deleted"}]}`
	a.body["/nodes"] = `{"data":[{"node":"pve1"},{"node":"pve2","status":"online"}]}`
	a.body["/nodes/pve1/network"], a.body["/nodes/pve2/network"] = `{"data":[],"changes":"one"}`, `500!{"data":null}`
	first := g.see(t, conn)
	a.body["/cluster/sdn/zones"] = `{"data":[{"state":"deleted","zone":"b"},{"zone":"a","pending":{"mtu":"1400","nodes":"pve2,pve1"},"state":"new"}]}`
	a.body["/nodes"] = `{"data":[{"node":"pve2","status":"online"},{"node":"pve1"}]}`
	one, _ := json.Marshal(first)
	if two, _ := json.Marshal(g.see(t, conn)); string(one) != string(two) || first.Digest == "" || len(first.Waiting) != 3 {
		t.Errorf("another order:\n%s\n%s", one, two)
	}
}

// An older Proxmox does not show the subnets of a network that is to be deleted.
func TestLookAtDeletedNetwork(t *testing.T) {
	g, a, conn := fixed(t)
	const gone = `500!{"data":null,"message":"sdn vnet 'web' does not exist\n"}`
	a.body["/cluster/sdn/vnets"] = `{"data":[{"vnet":"web","zone":"lab","state":"deleted","pending":{}}]}`
	a.body["/cluster/sdn/vnets/web/subnets"] = gone
	if l := g.see(t, conn); !slices.Equal(brief(l.Waiting), []string{"vnet web deleted"}) {
		t.Errorf("%q", brief(l.Waiting))
	}
	a.body["/cluster/sdn/vnets/web/subnets"] = `500!{"data":null,"message":"got timeout"}`
	if l, err := g.Look(t.Context(), conn); err == nil {
		t.Errorf("subnets that cannot be read: %+v", l)
	}
	// The network was deleted while the guard looked.
	a.body["/cluster/sdn/vnets"] = `{"data":[{"vnet":"web","zone":"lab"}]}`
	a.body["/cluster/sdn/vnets/web/subnets"] = `400!{"data":null,"errors":{"vnet":"could not find vnet 'web'"},"message":"Parameter verification failed.\n"}`
	if l, err := g.Look(t.Context(), conn); err == nil {
		t.Errorf("a network that comes and goes: %+v", l)
	}
}

func TestLookIsGentle(t *testing.T) {
	g, a, conn := fixed(t)
	var rows []string
	for i := range 40 {
		rows = append(rows, `{"vnet":"v`+string(rune('a'+i%26))+string(rune('a'+i/26))+`","zone":"lab"}`)
	}
	a.body["/cluster/sdn/vnets"] = `{"data":[` + strings.Join(rows, ",") + `]}`
	g.see(t, conn)
	if a.most > atOnce {
		t.Errorf("%d reads at once", a.most)
	}
}

func connect(t *testing.T, k *api.Kit, id string, c *lab.Cluster) {
	t.Helper()
	apitest.Connect(t, k, id, c.URL, lab.Token)
}
