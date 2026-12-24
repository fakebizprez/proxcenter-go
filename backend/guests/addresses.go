package guests

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// addresses answers which address, system and number of snapshots the guests of
// one page of the list have.
type addresses struct {
	agents  *agents
	details recent[details]
	systems recent[*system]
}

type details struct {
	IP        *string `json:"ip"`
	Snapshots *int    `json:"snapshots"`
	System    *system `json:"osInfo"`
}

const (
	mostGuests = 200              // more than a page of the table shows
	askFor     = 20 * time.Second // calls that could not start by then are for the next request
	detailsFor = time.Minute
	systemFor  = 6 * time.Hour
)

// recent keeps values for a while.
type recent[V any] struct {
	mu     sync.Mutex
	values map[guest]recentValue[V]
}

type recentValue[V any] struct {
	value V
	until time.Time
}

func (r *recent[V]) get(g guest) (V, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.values[g]
	return v.value, ok && time.Now().Before(v.until)
}

func (r *recent[V]) keep(g guest, value V, during time.Duration) {
	const most = 10_000
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if r.values == nil {
		r.values = map[guest]recentValue[V]{}
	}
	if len(r.values) >= most {
		for old, v := range r.values {
			if now.After(v.until) || len(r.values) >= most {
				delete(r.values, old)
			}
		}
	}
	r.values[g] = recentValue[V]{value, now.Add(during)}
}

// wanted is a guest a request names, with the state the browser saw.
type wanted struct {
	guest
	status string
}

func (w wanted) key() string { return w.conn + ":" + w.kind + ":" + w.node + ":" + w.vmid }

// wantedGuests reads the list of a request by connection. It leaves out entries
// that are not in the right form.
func wantedGuests(list []any) map[string][]wanted {
	out := map[string][]wanted{}
	for _, v := range list {
		item, _ := v.(map[string]any)
		text := func(name string) string { s, _ := item[name].(string); return s }
		w := wanted{guest{text("connId"), text("type"), text("node"), loose.Text(item["vmid"])}, text("status")}
		if w.conn != "" && tenant.CheckGuestPath(w.kind, w.node, w.vmid) == nil {
			out[w.conn] = append(out[w.conn], w)
		}
	}
	return out
}

// eachConnection opens the connections of the guests a request names, and calls
// f with those the caller may see. A connection that cannot be read adds
// nothing.
func eachConnection(c *api.Call, list []any, f func(proxmox.Connection, []wanted) error) error {
	scope, err := c.Scope("vm.view")
	if err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	grants, err := c.Grants()
	if err != nil {
		return err
	}
	_, masked := infra.Mask()
	var wg sync.WaitGroup
	for id, guests := range wantedGuests(list) {
		wg.Go(func() {
			conn, err := c.PVE(id)
			if err == nil && (masked || !scope.All()) {
				// The pool, tags and node come from the cluster, never from the request.
				var rows []object
				if rows, err = proxmox.Get[[]object](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm"); err == nil {
					guests = visible(guests, rows, infra, func(node string, r object) bool {
						return tenant.CanGuest(grants, "vm.view", id, node, r)
					})
				}
			}
			if err == nil {
				err = f(conn, guests)
			}
			if err != nil {
				c.Log.Error("cannot read the guests of a connection", "connection", id, "error", err)
			}
		})
	}
	wg.Wait()
	return nil
}

func visible(guests []wanted, rows []object, infra tenant.Infra, can func(node string, r object) bool) (out []wanted) {
	there, all := map[string]object{}, []tenant.Guest{}
	for _, r := range rows {
		g := guestOf("", r)
		there[g.kind+":"+g.vmid] = r
		vmid, _ := strconv.Atoi(g.vmid)
		all = append(all, tenant.Guest{VMID: vmid, Type: g.kind, Node: g.node, Pool: loose.Text(r["pool"])})
	}
	for _, g := range guests {
		r := there[g.kind+":"+g.vmid]
		if r != nil && infra.PickGuests(g.conn, all).Has(g.kind, g.vmid) && can(loose.Text(r["node"]), r) {
			out = append(out, g)
		}
	}
	return out
}

// show answers POST vms/ips.
func (a *addresses) show(c *api.Call) error {
	if _, err := c.Scope("vm.view"); err != nil {
		return err
	}
	in, _ := loose.ReadOr(c.R.Body)
	list, _ := in["vms"].([]any)
	if len(list) > mostGuests {
		return api.Refuse(http.StatusBadRequest, "At most 200 guests per request")
	}
	until := time.Now().Add(askFor)
	var mu sync.Mutex
	data, pending := map[string]details{}, []string{}
	err := eachConnection(c, list, func(conn proxmox.Connection, guests []wanted) error {
		_, err := all(guests, func(g wanted) (struct{}, error) {
			d, ok := a.details.get(g.guest)
			var err error
			if !ok {
				if d, err = a.read(c.Context(), c.Proxmox, conn, g, until); err == nil {
					a.details.keep(g.guest, d, detailsFor)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				data[g.key()] = d
			} else if errors.Is(err, errLate) {
				pending = append(pending, g.key())
			}
			return struct{}{}, nil
		})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": data, "pending": pending})
}

var configuredAddress = regexp.MustCompile(`ip=([^/,]+)`)

func fixedIP(line any) *string {
	if m := configuredAddress.FindStringSubmatch(loose.Text(line)); m != nil && m[1] != "dhcp" {
		return &m[1]
	}
	return nil
}

// read asks for the details of a guest. What Proxmox refuses stays empty. The
// only error is errLate, when no time was left for a call.
func (a *addresses) read(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, g wanted, until time.Time) (d details, err error) {
	config, _ := proxmox.Get[object](ctx, client, conn, g.path("/config"))
	// worker reads a list through a worker of the node.
	worker := func(path string, v any) error {
		release, err := a.agents.worker(ctx, g.guest, until)
		if err != nil {
			return err
		}
		defer release()
		data, err := client.PVE(ctx, conn, proxmox.Request{Path: g.path(path)})
		if err != nil {
			return err
		}
		return json.Unmarshal(data, v)
	}
	var wg sync.WaitGroup
	var snapshotsErr, addressErr error
	wg.Go(func() {
		var answer any
		if snapshotsErr = worker("/snapshot", &answer); snapshotsErr == nil {
			list, _ := answer.([]any)
			n := 0
			for _, v := range list {
				if s, _ := v.(map[string]any); s["name"] != "current" {
					n++
				}
			}
			d.Snapshots = &n
		}
	})
	switch {
	case g.status != "running":
	case g.kind == "lxc":
		var cards []object
		addressErr = worker("/interfaces", &cards)
		if ip := liveContainerAddress(cards); ip != "" {
			d.IP = &ip
		} else {
			d.IP = fixedIP(config["net0"])
		}
		d.System = containerSystem(config)
	default:
		d.IP = fixedIP(config["ipconfig0"])
		if hasAgent(config) && !a.agents.isQuiet(g.guest) {
			addressErr = a.ask(ctx, client, conn, g.guest, until, &d)
		}
	}
	wg.Wait()
	for _, err := range []error{snapshotsErr, addressErr} {
		if errors.Is(err, errLate) {
			return d, errLate
		}
	}
	return d, nil
}

// ask reads the address and the system from the agent of a virtual machine. The
// system hardly ever changes, so it is kept for long, even when the agent is
// too old to tell.
func (a *addresses) ask(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, g guest, until time.Time, d *details) error {
	raw, err := a.agents.call(ctx, client, conn, g, "network-get-interfaces", true, until)
	if err != nil {
		return err
	}
	var answer struct{ Result []object }
	_ = json.Unmarshal(raw, &answer)
	cards := answer.Result[:0:0]
	for _, card := range answer.Result {
		if card["name"] != "lo" {
			cards = append(cards, card)
		}
	}
	if ip := firstAddress(cards); ip != "" {
		d.IP = &ip
	}
	known, ok := a.systems.get(g)
	if !ok {
		var o object
		err := a.agents.result(ctx, client, conn, g, "get-osinfo", false, until, &o)
		if errors.Is(err, errLate) {
			return err
		}
		if err == nil {
			known = systemOf(o)
		}
		a.systems.keep(g, known, systemFor)
	}
	d.System = known
	return nil
}
