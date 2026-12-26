package netguard

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// The kinds of a change, in the order of the list.
const (
	Zone       = "zone"
	VNet       = "vnet"
	Subnet     = "subnet"
	Controller = "controller"
	fabric     = "fabric"
	fabricNode = "fabricNode"
	prefixList = "prefixList"
	routeMap   = "routeMap"
	node       = "node"
)

var kinds = []string{Zone, VNet, Subnet, Controller, fabric, fabricNode, prefixList, routeMap, node}

// The states of an object that waits.
const (
	isNew     = "new"
	isChanged = "changed"
	isDeleted = "deleted" // also what Proxmox writes for a field that goes away
)

// Change is something that waits to be applied.
type Change struct {
	Kind  string  `json:"kind"`
	ID    string  `json:"id"`
	In    *string `json:"in"` // the network of a subnet, the fabric of a node
	State string  `json:"state"`
	Owner *Owner  `json:"owner"`
	// Fields are what becomes different, and Diff is that for the cards of a node.
	Fields []Field `json:"fields,omitempty"`
	Diff   string  `json:"diff,omitempty"`

	next  map[string]string // the fields once it is applied
	noted bool              // we made it, and it is not as we made it
}

// Field is a value that changes. It is nil where there is none.
type Field struct {
	Name string  `json:"name"`
	From *string `json:"from"`
	To   *string `json:"to"`
}

// Look is what the guard found in a cluster.
type Look struct {
	Waiting []Change `json:"waiting"` // what somebody else put aside
	Ours    []Change `json:"ours"`
	Unread  []string `json:"unread"` // nodes that are on and did not say
	Digest  string   `json:"digest"` // of Waiting and Unread, "" for nothing
}

// Paused reports whether an apply would take something of somebody else.
func (l Look) Paused() bool { return len(l.Waiting)+len(l.Unread) > 0 }

const (
	atOnce = 8 // reads of one look
	tries  = 3
)

// errMoved says that a network went away while the guard looked.
var errMoved = errors.New("the networks of the cluster change all the time")

// Look reads everything that an apply would take. An error means that nobody
// knows what waits.
func (g *Guard) Look(ctx context.Context, conn proxmox.Connection) (Look, error) {
	var (
		all    []Change
		unread []string
		err    error
		start  = time.Now()
		s      = g.at(conn)
		began  = s.begin()
	)
	for range tries {
		if all, unread, err = g.read(ctx, conn); !errors.Is(err, errMoved) {
			break
		}
	}
	ours, rest := s.end(began, all, err)
	if err != nil {
		return Look{}, err
	}
	l := Look{Waiting: []Change{}, Ours: append([]Change{}, ours...), Unread: append([]string{}, unread...)}
	for _, c := range rest {
		known, err := g.known(ctx, conn.ID, c)
		if err != nil {
			return Look{}, fmt.Errorf("look up what waits on a cluster: %w", err)
		}
		if known {
			l.Ours = append(l.Ours, c)
		} else {
			l.Waiting = append(l.Waiting, c)
		}
	}
	for _, list := range [][]Change{l.Waiting, l.Ours} {
		slices.SortFunc(list, func(a, b Change) int {
			return cmp.Or(slices.Index(kinds, a.Kind)-slices.Index(kinds, b.Kind), cmp.Compare(a.within(), b.within()), cmp.Compare(a.ID, b.ID))
		})
	}
	slices.Sort(l.Unread)
	if err := g.name(ctx, conn, l.Waiting, l.Ours); err != nil {
		return Look{}, err
	}
	if l.Paused() {
		raw, err := json.Marshal(Look{Waiting: l.Waiting, Unread: l.Unread})
		if err != nil {
			return Look{}, err
		}
		sum := sha256.Sum256(raw)
		l.Digest = hex.EncodeToString(sum[:])
	} else {
		g.calm(conn, start)
	}
	return l, nil
}

func (c Change) within() string {
	if c.In == nil {
		return ""
	}
	return *c.In
}

type object = map[string]any

// ask reads a path. A version of Proxmox that does not know it says 501, and
// then nothing of that kind can wait.
func (g *Guard) ask(ctx context.Context, conn proxmox.Connection, r proxmox.Request) (json.RawMessage, error) {
	raw, err := g.kit.Proxmox.PVE(ctx, conn, r)
	if unknownPath(err) {
		return nil, nil
	}
	return raw, err
}

func unknownPath(err error) bool {
	var refusal *proxmox.StatusError
	return errors.As(err, &refusal) && refusal.Status == http.StatusNotImplemented
}

func rows(raw json.RawMessage) ([]object, error) {
	var out []object
	if raw == nil {
		return nil, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("unexpected answer from Proxmox: %w", err)
	}
	return out, nil
}

// part is a list of objects with what waits in it.
type part struct {
	kind, path string
	found      []object
}

// read asks for the networks and the nodes first, then for what is in each of
// them, which takes longest, and for the lists at the end. So what somebody puts
// into a list while the guard looks is found.
func (g *Guard) read(ctx context.Context, conn proxmox.Connection) (all []Change, unread []string, err error) {
	const networks = "/cluster/sdn/vnets?pending=1"
	var (
		before      = part{path: networks}
		machines    = part{path: "/nodes"}
		zones       = part{kind: Zone, path: "/cluster/sdn/zones?pending=1"}
		vnets       = part{kind: VNet, path: networks}
		controllers = part{kind: Controller, path: "/cluster/sdn/controllers?pending=1"}
		// Without verbose it names the lists that wait, and not what changes.
		prefixLists = part{kind: prefixList, path: "/cluster/sdn/prefix-lists?pending=1&verbose=1"}
		routeMaps   = part{kind: routeMap, path: "/cluster/sdn/route-maps/entries?pending=1"}
		fabrics     = part{kind: fabric}
		members     = part{kind: fabricNode}
	)
	list := func(parts ...*part) (jobs []func() error) {
		for _, p := range parts {
			jobs = append(jobs, func() error {
				raw, err := g.ask(ctx, conn, proxmox.Request{Path: p.path})
				if err == nil {
					p.found, err = rows(raw)
				}
				return err
			})
		}
		return jobs
	}
	if err := together(list(&before, &machines)); err != nil {
		return nil, nil, err
	}

	var subnets []*[]Change
	asked := map[string]bool{}
	inside := func(vnets part) (jobs []func() error) {
		for _, v := range vnets.found {
			name, found := loose.Text(v[VNet]), new([]Change)
			if name == "" || asked[name] {
				continue
			}
			asked[name], subnets = true, append(subnets, found)
			jobs = append(jobs, func() (err error) { *found, err = g.subnets(ctx, conn, name, v["state"] == isDeleted); return err })
		}
		return jobs
	}
	jobs := inside(before)
	var (
		cards = make([]string, len(machines.found))
		blind = make([]bool, len(machines.found))
	)
	for i, m := range machines.found {
		// No apply reaches a node that is off.
		if name := loose.Text(m[node]); name != "" && m["status"] != "offline" {
			jobs = append(jobs, func() (err error) { cards[i], blind[i], err = g.cards(ctx, conn, name); return err })
		}
	}
	if err := together(jobs); err != nil {
		return nil, nil, err
	}

	jobs = append(list(&zones, &vnets, &controllers, &prefixLists, &routeMaps),
		func() (err error) { fabrics.found, members.found, err = g.fabrics(ctx, conn); return err })
	if err := together(jobs); err != nil {
		return nil, nil, err
	}
	if err := together(inside(vnets)); err != nil { // of networks that came meanwhile
		return nil, nil, err
	}

	for _, p := range []part{zones, vnets, controllers, prefixLists, routeMaps, fabrics, members} {
		all = append(all, waiting(p.kind, p.found)...)
	}
	for _, found := range subnets {
		all = append(all, *found...)
	}
	for i, m := range machines.found {
		name := loose.Text(m[node])
		if cards[i] != "" {
			all = append(all, Change{Kind: node, ID: name, State: isChanged, Diff: cards[i]})
		}
		if blind[i] {
			unread = append(unread, name)
		}
	}
	return all, unread, nil
}

func (g *Guard) fabrics(ctx context.Context, conn proxmox.Connection) (fabrics, members []object, err error) {
	raw, err := g.ask(ctx, conn, proxmox.Request{Path: "/cluster/sdn/fabrics/all?pending=1"})
	if err != nil || raw == nil {
		return nil, nil, err
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("[]")) {
		return nil, nil, nil
	}
	var found struct{ Fabrics, Nodes []object }
	if err := json.Unmarshal(raw, &found); err != nil {
		return nil, nil, fmt.Errorf("unexpected answer from Proxmox: %w", err)
	}
	return found.Fabrics, found.Nodes, nil
}

// subnets returns what waits in one network.
func (g *Guard) subnets(ctx context.Context, conn proxmox.Connection, vnet string, deleted bool) ([]Change, error) {
	raw, err := g.ask(ctx, conn, proxmox.Request{Path: "/cluster/sdn/vnets/" + proxmox.Escape(vnet) + "/subnets?pending=1"})
	if absent(err) {
		if deleted {
			return nil, nil // an older Proxmox does not find a network that is to go
		}
		return nil, errMoved
	}
	if err != nil {
		return nil, err
	}
	found, err := rows(raw)
	out := waiting(Subnet, found)
	for i := range out {
		out[i].In = &vnet
	}
	return out, err
}

// absent reports whether Proxmox says that a network is not there.
func absent(err error) bool {
	var refusal *proxmox.StatusError
	return errors.As(err, &refusal) && (refusal.Status == http.StatusNotFound || strings.Contains(refusal.Message, "does not exist") || strings.Contains(refusal.Message, "could not find"))
}

// cards returns how interfaces.new of a node differs from what it uses. The
// answer has that beside its data. blind means that the node did not say.
func (g *Guard) cards(ctx context.Context, conn proxmox.Connection, name string) (diff string, blind bool, err error) {
	raw, err := g.ask(ctx, conn, proxmox.Request{Path: "/nodes/" + proxmox.Escape(name) + "/network", Envelope: true})
	var answer struct{ Changes *string }
	if err == nil && raw != nil {
		err = json.Unmarshal(raw, &answer)
	}
	if ctx.Err() != nil {
		return "", false, ctx.Err()
	}
	if err != nil {
		g.kit.Log.Warn("a node does not say whether its network waits for a change", "connection", conn.ID, "node", name, "error", err)
		return "", true, nil
	}
	if answer.Changes != nil {
		diff = *answer.Changes
	}
	return diff, false, nil
}

// names are the fields that say which object it is, for a new one they are among
// its changes.
var names = map[string][]string{Zone: {Zone}, VNet: {VNet}, Subnet: {Subnet, "id", VNet}, Controller: {Controller}, fabric: {"id"}, fabricNode: {"node_id", "fabric_id"}, prefixList: {"id"}, routeMap: {"route-map-id", "order"}}

// waiting returns the objects of a list that have changes.
func waiting(kind string, found []object) []Change {
	var out []Change
	for _, o := range found {
		state, pending := loose.Text(o["state"]), o["pending"]
		if state == "" && pending == nil {
			continue
		}
		if state == "" {
			state = isChanged
		}
		changes, _ := pending.(object)
		read := func(key string) string {
			if v := loose.Text(o[key]); v != "" {
				return v
			}
			return loose.Text(changes[key])
		}
		c := Change{Kind: kind, ID: read(names[kind][0]), State: state, next: map[string]string{}}
		for _, from := range []object{o, changes} {
			for key, v := range from {
				c.next[key] = loose.Text(v)
			}
		}
		switch kind {
		case Subnet:
			c.ID = cmp.Or(c.ID, read("id"))
		case fabricNode:
			in := read("fabric_id")
			c.In = &in
		case routeMap:
			c.ID += "_" + read("order") // as Proxmox names it
		}
		if state == isNew && o["type"] != nil {
			changes = maps.Clone(changes)
			if changes == nil {
				changes = object{}
			}
			changes["type"] = o["type"]
		}
		for _, key := range slices.Sorted(maps.Keys(changes)) {
			if slices.Contains(names[kind], key) {
				continue
			}
			f := Field{Name: key, To: value(key, changes[key])}
			if state != isNew {
				f.From = value(key, o[key])
			}
			if changes[key] == isDeleted {
				f.To = nil
			}
			c.Fields = append(c.Fields, f)
		}
		out = append(out, c)
	}
	return out
}

// value writes a value as a text. Proxmox lists nodes in any order.
func value(key string, v any) *string {
	if v == nil {
		return nil
	}
	text := loose.Text(v)
	switch v.(type) {
	case []any, object:
		raw, _ := json.Marshal(v)
		text = string(raw)
	case string:
		if key != "peers" { // a person knows them in the order somebody chose
			text = sorted(key, text)
		}
	}
	return &text
}

// together runs jobs, a few at once, and returns the error of the first in the
// list that failed.
func together(jobs []func() error) error {
	var (
		work  sync.WaitGroup
		slots = make(chan struct{}, atOnce)
		errs  = make([]error, len(jobs))
	)
	for i, job := range jobs {
		slots <- struct{}{}
		work.Go(func() { defer func() { <-slots }(); errs[i] = job() })
	}
	work.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
