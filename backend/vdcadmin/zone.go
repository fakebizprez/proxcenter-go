package vdcadmin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/netguard"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

type sharedBridge struct {
	ID        string   `json:"id"`
	VDC       string   `json:"vdcId"`
	Bridge    string   `json:"bridge"`
	Label     *string  `json:"label"`
	CreatedAt web.Time `json:"createdAt"`
}

func listBridges(c *api.Call) error {
	rows, _ := c.DB.Query(c.Context(), `SELECT id, vdc_id, bridge, label, created_at FROM vdc_shared_bridges WHERE vdc_id = $1 ORDER BY bridge`, c.Param("id"))
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[sharedBridge])
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{all})
}

// setBridges replaces the shared bridges. As in Node, a body that is not JSON
// has none.
func setBridges(c *api.Call) error {
	in, err := loose.ReadOr(c.R.Body)
	if err != nil {
		in = nil
	}
	all, _ := in["bridges"].([]any)
	w := wishes{bridges: []bridge{}}
	for _, v := range all {
		o, _ := v.(map[string]any)
		name, _ := o["bridge"].(string)
		if name = strings.TrimSpace(name); name == "" || slices.ContainsFunc(w.bridges, func(b bridge) bool { return b.Name == name }) {
			continue
		}
		b := bridge{Name: name}
		if label, ok := o["label"].(string); ok {
			label = strings.TrimSpace(label)
			b.Label = &label
		}
		w.bridges = append(w.bridges, b)
	}
	v, err := find(c)
	if err != nil {
		return err
	}
	ctx := context.WithoutCancel(c.Context())
	if err := vdcnet.Alone(ctx, c.Kit, func() error {
		if err := w.checkPublic(ctx, c.Kit, v.Connection); err != nil {
			return err
		}
		return tx(ctx, c.Kit, func(tx pgx.Tx) error { return w.replace(ctx, tx, v.ID, nil) })
	}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true, "count": len(w.bridges)})
}

// zoneStatus is the zone a vDC should have next to the one Proxmox runs.
type zoneStatus struct {
	Zone    *string          `json:"zoneName"`
	Desired vdcnet.Zone      `json:"desired"`
	Live    *vdcnet.LiveZone `json:"live"`
	InSync  bool             `json:"inSync"`
	Changed *bool            `json:"changed,omitempty"`
}

func compare(pve vdcnet.Cluster, v vdc.Details) (s zoneStatus, err error) {
	s.Zone = v.Zone
	if s.Desired, err = pve.Wanted(v.Transport); err != nil {
		return s, err
	}
	others, err := pve.MemberPeers(v.ID)
	if err != nil {
		return s, err
	}
	s.Desired = s.Desired.With(others)
	if v.Zone != nil && *v.Zone != "" {
		if s.Live, err = pve.ReadZone(*v.Zone); err != nil {
			return s, err
		}
	}
	s.InSync = s.Live != nil && s.Desired.Equal(s.Live.Next())
	return s, nil
}

func open(c *api.Call) (context.Context, vdcnet.Cluster, vdc.Details, error) {
	ctx := context.WithoutCancel(c.Context())
	v, err := find(c)
	if err != nil {
		return ctx, vdcnet.Cluster{}, v, err
	}
	pve, err := vdcnet.Open(ctx, c.Kit, v.Connection)
	return ctx, pve, v, err
}

func showZone(c *api.Call) error {
	_, pve, v, err := open(c)
	if err != nil {
		return err
	}
	s, err := compare(pve, v)
	if err != nil {
		return failed(http.StatusBadGateway, "", err)
	}
	return c.JSON(http.StatusOK, data{s})
}

// syncZone writes the zone of a vDC again, or makes it when it is gone.
func syncZone(c *api.Call) error {
	return vdcnet.Alone(context.WithoutCancel(c.Context()), c.Kit, func() error { return syncAlone(c) })
}

func syncAlone(c *api.Call) error {
	ctx, pve, v, err := open(c)
	if err != nil {
		return err
	}
	if v.Zone == nil || *v.Zone == "" {
		return bad("This vDC has no SDN zone.")
	}
	s, err := compare(pve, v)
	changed := false
	if err == nil && (!s.InSync || s.Live.State != nil) {
		changed = true
		// What was compared is ours: it is what the database wants, or will be.
		drop := pve.Compared(*v.Zone, s.Live)
		if err = pve.Clear(); err == nil && s.Live == nil {
			_, err = pve.CreateZone(*v.Zone, s.Desired)
		} else if err == nil && !s.InSync {
			err = pve.UpdateZone(*v.Zone, s.Desired)
		}
		if !s.InSync {
			drop() // what was written has a note of its own
		}
		if err == nil {
			err = pve.Apply()
		}
		if err != nil {
			drop()
		} else {
			s, err = compare(pve, v)
		}
	}
	if err != nil {
		return failed(http.StatusBadGateway, "", err)
	}
	s.Changed = &changed
	if _, err := c.Audit.Record(ctx, record("update", v.ID, *v.Zone, map[string]any{"operation": "zone-sync", "changed": changed, "peers": s.Desired.Peers, "mtu": s.Desired.MTU})); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{s})
}

// port is the VLAN interface a transport network needs on each node.
type port struct {
	name, key string // key is cidr or cidr6
	bits      int
	mtu       *int
}

func portOf(t vdc.Transport) (port, error) {
	if t.Mode != "transport" {
		return port{}, badTransport("the vDC is not in transport network mode.")
	}
	if t.CIDR == nil || interfaceName(t) == "" {
		return port{}, badTransport("the transport network is incomplete.")
	}
	network, ok := vdc.CIDR(*t.CIDR)
	if !ok {
		return port{}, badTransport("the transport network is incomplete.")
	}
	p := port{name: interfaceName(t), key: "cidr", bits: network.Bits()}
	if network.Addr().Is6() {
		p.key = "cidr6"
	}
	if t.MTU != nil {
		const overhead = 50 // of VXLAN
		mtu := *t.MTU + overhead
		p.mtu = &mtu
	}
	return p, nil
}

// facts are the address and the MTU of an interface.
type facts struct {
	cidr string
	mtu  *int
}

func (f facts) String() string {
	text := f.cidr
	if text == "" {
		text = "?"
	}
	if f.mtu != nil {
		text += ", MTU " + strconv.Itoa(*f.mtu)
	}
	return text
}

// fits reports whether an interface is what is wanted. An MTU nobody asks for
// may be anything.
func (f facts) fits(want facts) bool {
	return f.cidr == want.cidr && (want.mtu == nil || f.mtu != nil && *f.mtu == *want.mtu)
}

func networkPath(node string) string { return "/nodes/" + proxmox.Escape(node) + "/network" }

// carries reads the interface of a transport network on a node, or nil. waits
// says that the node has a change of its network that it does not use yet.
func (p port) carries(ctx context.Context, k *api.Kit, conn proxmox.Connection, node string) (have *facts, waits bool, err error) {
	raw, err := k.Proxmox.PVE(ctx, conn, proxmox.Request{Path: networkPath(node), Envelope: true})
	if err != nil {
		return nil, false, err
	}
	var answer struct {
		Data    []map[string]any
		Changes string
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return nil, false, fmt.Errorf("unexpected answer from Proxmox: %w", err)
	}
	waits = answer.Changes != ""
	for _, i := range answer.Data {
		if loose.Text(i["iface"]) != p.name {
			continue
		}
		have := facts{cidr: strings.TrimSpace(loose.Text(i[p.key]))}
		if mtu, ok := loose.Whole(i["mtu"]); ok && mtu != 0 {
			have.mtu = &mtu
		}
		return &have, waits, nil
	}
	return nil, waits, nil
}

type nodePort struct {
	Node    string  `json:"node"`
	Port    string  `json:"iface"`
	State   string  `json:"state"` // provisioned, missing, drift or unreachable
	Wanted  string  `json:"wanted"`
	Found   *string `json:"found"`
	Message string  `json:"message,omitempty"`
}

func showInterfaces(c *api.Call) error {
	ctx, pve, v, err := open(c)
	if err != nil {
		return err
	}
	out := []nodePort{}
	if v.Transport.Mode != "transport" {
		return c.JSON(http.StatusOK, data{map[string]any{"nodes": out}})
	}
	p, err := portOf(v.Transport)
	if err != nil {
		return err
	}
	names := nodesOf(v.Transport)
	out = make([]nodePort, len(names))
	var wait sync.WaitGroup
	for i, name := range names {
		wait.Go(func() {
			want := facts{v.Transport.NodeAddresses[name] + "/" + strconv.Itoa(p.bits), p.mtu}
			at := nodePort{Node: name, Port: p.name, Wanted: want.String(), State: "missing"}
			switch have, _, err := p.carries(ctx, c.Kit, pve.Conn, name); {
			case err != nil:
				at.State, at.Message = "unreachable", explain(c, err)
			case have != nil:
				text := have.String()
				at.Found, at.State = &text, "drift"
				if have.fits(want) {
					at.State = "provisioned"
				}
			}
			out[i] = at
		})
	}
	wait.Wait()
	return c.JSON(http.StatusOK, data{map[string]any{"nodes": out}})
}

// trouble is an error about one node whose text is for the caller.
type trouble string

func (t trouble) Error() string { return string(t) }

const errWaits = trouble("A change of its network waits already. Load it or take it back on the node first, because this would load it too.")

// explain words an error for the answer about one node.
func explain(c *api.Call, err error) string {
	var own trouble
	if errors.As(err, &own) {
		return own.Error()
	}
	text, ok := vdcnet.Words(err)
	if !ok {
		c.Log.Error("cannot read or change the network of a node", "error", err)
		return "Server error"
	}
	return text
}

type provisioned struct {
	Node    string `json:"node"`
	Port    string `json:"iface"`
	Action  string `json:"action"` // created, updated, unchanged or error
	Message string `json:"message,omitempty"`
}

// provision makes the interface of a transport network on each node and loads
// the network of the node again. A node that fails does not stop the others.
func provision(c *api.Call) error {
	ctx, pve, v, err := open(c)
	if err != nil {
		return err
	}
	p, err := portOf(v.Transport)
	if err != nil {
		return err
	}
	results, status, changed := []provisioned{}, audit.Success, false
	for _, name := range nodesOf(v.Transport) {
		at := provisioned{Node: name, Port: p.name}
		if at.Action, err = p.provision(ctx, c.Kit, pve.Conn, name, v); err != nil {
			at.Action, at.Message, status = "error", explain(c, err), audit.Failure
		}
		changed = changed || at.Action == "created" || at.Action == "updated"
		results = append(results, at)
	}
	// Proxmox picks the address of a tunnel when it applies a zone, so it must do
	// that again now that the interfaces are there.
	held := false
	if changed {
		if err := pve.Apply(); err != nil {
			held = vdcnet.Waits(err)
			c.Log.Warn("cannot apply the zone of a vDC after its interfaces were made", "vdc", v.ID, "error", err)
		}
	}
	row := record("update", v.ID, v.ID, map[string]any{"operation": "transport-provision", "results": results})
	row.Status = status
	if _, err := c.Audit.Record(ctx, row); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, done{map[string]any{"results": results}, held})
}

func (p port) provision(ctx context.Context, k *api.Kit, conn proxmox.Connection, node string, v vdc.Details) (string, error) {
	have, waits, err := p.carries(ctx, k, conn, node)
	if err != nil {
		return "", err
	}
	if waits {
		return "", errWaits
	}
	want := facts{v.Transport.NodeAddresses[node] + "/" + strconv.Itoa(p.bits), p.mtu}
	if have != nil && have.fits(want) {
		return "unchanged", nil
	}
	form := proxmox.Form{{"type", "vlan"}, {p.key, want.cidr}, {"autostart", "1"}, {"comments", "ProxCenter vDC " + v.Slug + ": VXLAN transport"}}
	if p.mtu != nil {
		form.Add("mtu", strconv.Itoa(*p.mtu))
	}
	r, action := proxmox.Request{Method: http.MethodPut, Path: networkPath(node) + "/" + proxmox.Escape(p.name)}, "updated"
	if have == nil {
		form.Add("iface", p.name)
		r, action = proxmox.Request{Method: http.MethodPost, Path: networkPath(node)}, "created"
	}
	r.Body = form
	defer netguard.Of(k).Loading(conn, node)() // or the change would pause everybody until the node uses it
	if _, err := k.Proxmox.PVE(ctx, conn, r); err != nil {
		return "", err
	}
	raw, err := k.Proxmox.PVE(ctx, conn, proxmox.Request{Method: http.MethodPut, Path: networkPath(node)})
	if err != nil {
		return "", err
	}
	return action, loaded(ctx, k, conn, node, raw)
}

// loaded waits until a node uses its network. The look before the apply would find
// our own change there otherwise.
func loaded(ctx context.Context, k *api.Kit, conn proxmox.Connection, node string, task json.RawMessage) error {
	var upid string
	if _ = json.Unmarshal(task, &upid); proxmox.TaskNode(upid) == "" {
		return nil
	}
	err := k.Proxmox.WaitForTask(ctx, conn, node, upid, proxmox.TaskWait{Timeout: 2 * time.Minute, Interval: 1500 * time.Millisecond, AcceptWarnings: true})
	var failed *proxmox.TaskError
	if errors.As(err, &failed) {
		return trouble("The node did not load its network: " + failed.Exit)
	}
	return err
}
