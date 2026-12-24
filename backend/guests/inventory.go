package guests

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// inventory reads the guests of every cluster for the list of guests. It keeps
// what it read for a while, because many pages ask for that list, and reads a
// configuration only when it has to: a cluster has one for each guest.
type inventory struct {
	agents   *agents
	mu       sync.Mutex
	clusters map[string]*fleet
}

const (
	listFor      = 15 * time.Second
	configFor    = 15 * time.Minute
	probeEvery   = 15 * time.Minute // the addresses of one guest
	indexEvery   = 5 * time.Minute  // the addresses of a cluster
	addressFor   = 7 * 24 * time.Hour
	refreshEvery = 30 * time.Second // for someone who asks to read again
	restFor      = time.Minute      // after a slow or failed read
	slowRead     = 5 * time.Second
	startConfigs = 20 * time.Second // no read starts later
	waitConfigs  = 25 * time.Second
	startProbes  = time.Minute
	readsAtOnce  = 4 // on one cluster
	readsPerNode = 2
)

// fleet is what is known of one cluster.
type fleet struct {
	inv *inventory

	mu       sync.Mutex
	last     listing
	reading  *readingList
	forced   time.Time
	resting  time.Time // no configuration is read before
	configs  map[string]kept
	failed   map[string]time.Time
	running  map[string]chan struct{} // configurations being read
	live     map[string]address       // nil until first read
	indexed  time.Time
	indexing bool
	probed   map[string]time.Time
}

type listing struct {
	guests, nodes     []object
	guestsOK, nodesOK bool
	at                time.Time
}

type readingList struct {
	done   chan struct{}
	result listing
}

type kept struct {
	facts       facts
	most        float64 // the size of the first disk when it was read
	read, until time.Time
}

func (k kept) fresh(most float64) bool { return time.Now().Before(k.until) && k.most == most }

// address is what a guest last said about its network.
type address struct {
	ips, macs []string
	seen      time.Time
	stale     bool // the guest did not confirm it since
}

// of returns what is known of a cluster. A connection that now leads elsewhere
// starts anew.
func (i *inventory) of(conn proxmox.Connection) *fleet {
	i.mu.Lock()
	defer i.mu.Unlock()
	key := conn.ID + " " + conn.BaseURL
	if i.clusters == nil {
		i.clusters = map[string]*fleet{}
	}
	if i.clusters[key] == nil {
		i.clusters[key] = &fleet{inv: i, configs: map[string]kept{}, failed: map[string]time.Time{}, running: map[string]chan struct{}{}, probed: map[string]time.Time{}}
	}
	return i.clusters[key]
}

func factKey(kind, vmid string) string {
	if kind != "lxc" {
		kind = "qemu"
	}
	return kind + "/" + vmid
}

// forget drops what is known of a guest that is gone. A new guest may get its
// number.
func (i *inventory) forget(g guest) {
	i.mu.Lock()
	all := maps.Clone(i.clusters)
	i.mu.Unlock()
	key := factKey(g.kind, g.vmid)
	for id, c := range all {
		if len(id) > len(g.conn) && id[:len(g.conn)+1] == g.conn+" " {
			c.mu.Lock()
			delete(c.configs, key)
			delete(c.live, key)
			delete(c.probed, key)
			c.mu.Unlock()
		}
	}
}

// mayForce reports whether everything may be read again now.
func (c *fleet) mayForce() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.forced) < refreshEvery {
		return false
	}
	c.forced = time.Now()
	return true
}

// list returns the guests and nodes. Requests that arrive together share one
// read, which goes on when the first of them leaves.
func (c *fleet) list(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, force bool) (listing, error) {
	c.mu.Lock()
	r := c.reading
	if r == nil {
		if !force && time.Since(c.last.at) < listFor {
			defer c.mu.Unlock()
			return c.last, nil
		}
		r = &readingList{done: make(chan struct{})}
		c.reading = r
		go func() {
			defer close(r.done)
			r.result = readList(context.WithoutCancel(ctx), client, conn)
			c.mu.Lock()
			defer c.mu.Unlock()
			c.reading = nil
			if r.result.guestsOK && r.result.nodesOK {
				c.last = r.result
				c.dropGone(r.result.guests)
			}
		}()
	}
	c.mu.Unlock()
	select {
	case <-r.done:
		return r.result, nil
	case <-ctx.Done():
		return listing{}, ctx.Err()
	}
}

func readList(ctx context.Context, client *proxmox.Client, conn proxmox.Connection) (l listing) {
	var wg sync.WaitGroup
	read := func(path string, to *[]object, ok *bool) {
		wg.Go(func() {
			rows, err := proxmox.Get[[]object](ctx, client, conn, path)
			*to, *ok = rows, err == nil
		})
	}
	read("/cluster/resources?type=vm", &l.guests, &l.guestsOK)
	read("/nodes", &l.nodes, &l.nodesOK)
	wg.Wait()
	l.at = time.Now()
	return l
}

// dropGone forgets the configurations of guests the cluster no longer has.
func (c *fleet) dropGone(guests []object) {
	there := map[string]bool{}
	for _, r := range guests {
		g := guestOf("", r)
		there[factKey(g.kind, g.vmid)] = true
	}
	maps.DeleteFunc(c.configs, func(key string, _ kept) bool { return !there[key] })
	maps.DeleteFunc(c.failed, func(key string, _ time.Time) bool { return !there[key] })
}

// gate stops a series of reads when its time is up, or when Proxmox is slow:
// more calls would make a slow server slower.
type gate struct {
	until time.Time
	slow  atomic.Bool
}

var errGate = errors.New("the cluster is slow, or no time is left")

// run does one read in a slot of the cluster.
func (c *fleet) run(ctx context.Context, g guest, gt *gate, read func() error) error {
	node, err := c.inv.agents.slots.take(ctx, "read "+g.conn+"/"+g.node, readsPerNode, gt.until)
	if err != nil {
		return errGate
	}
	defer node()
	whole, err := c.inv.agents.slots.take(ctx, "read "+g.conn, readsAtOnce, gt.until)
	if err != nil {
		return errGate
	}
	defer whole()
	if gt.slow.Load() {
		return errGate
	}
	started := time.Now()
	err = read()
	var lost *proxmox.ConnError
	if time.Since(started) > slowRead || errors.As(err, &lost) && (lost.Class == proxmox.ConnectTimeout || lost.Class == proxmox.NoAnswer) {
		gt.slow.Store(true)
	}
	return err
}

// readConfigs reads the configurations that are missing or old, or all with
// force. It leaves out guests on a node that is off, whose calls only fail.
// online is nil when that is not known.
func (c *fleet) readConfigs(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, rows []*row, online map[string]bool, force bool) {
	ctx = context.WithoutCancel(ctx) // other requests may wait for these reads
	gt := &gate{until: time.Now().Add(startConfigs)}
	var waits []chan struct{}
	c.mu.Lock()
	for _, r := range rows {
		if r.Node == "" || online != nil && !online[r.Node] {
			continue
		}
		key := factKey(r.Type, r.VMID)
		if running := c.running[key]; running != nil {
			waits = append(waits, running)
			continue
		}
		have, there := c.configs[key]
		if !force && there && have.fresh(r.MaxDisk) || time.Now().Before(c.resting) || !force && time.Since(c.failed[key]) < restFor {
			continue
		}
		done := make(chan struct{})
		c.running[key] = done
		waits = append(waits, done)
		go c.readConfig(ctx, client, conn, r.guest(), r.MaxDisk, gt, key, done)
	}
	c.mu.Unlock()
	late := time.NewTimer(waitConfigs)
	defer late.Stop()
	for _, done := range waits {
		select {
		case <-done:
		case <-late.C:
			return
		}
	}
}

func (c *fleet) readConfig(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, g guest, most float64, gt *gate, key string, done chan struct{}) {
	if g.kind != "lxc" {
		g.kind = "qemu"
	}
	var config object
	err := c.run(ctx, g, gt, func() (err error) {
		config, err = proxmox.Get[object](ctx, client, conn, g.path("/config"))
		return err
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if gt.slow.Load() {
		c.resting = now.Add(restFor)
	}
	switch {
	case err == nil && config != nil:
		early := time.Duration(rand.Int64N(int64(configFor / 5))) // so that they do not all end together
		c.configs[key] = kept{facts: factsOf(config, g.kind), most: most, read: now, until: now.Add(configFor - early)}
		delete(c.failed, key)
	case err != nil && !errors.Is(err, errGate):
		c.failed[key] = now
	}
	delete(c.running, key)
	close(done)
}

// addConfigs puts what is known of the configurations into the rows. It reports
// whether something is missing or old, and the time of the oldest read.
func (c *fleet) addConfigs(rows []*row, oldest *time.Time) (partial bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range rows {
		k, ok := c.configs[factKey(r.Type, r.VMID)]
		if !ok {
			r.facts, partial = noFacts(), true
			continue
		}
		r.facts = k.facts
		partial = partial || !k.fresh(r.MaxDisk)
		if k.read.Before(*oldest) {
			*oldest = k.read
		}
	}
	return partial
}

// addAddresses adds the addresses the guests last reported. With refresh, rows
// are all guests of the cluster and their addresses are read again in the
// background when it is time. It reports whether that happens for the first
// time.
func (c *fleet) addAddresses(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, rows []*row, refresh bool) (first bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if refresh && (c.indexing || time.Since(c.indexed) >= indexEvery) {
		first = c.live == nil
		if !c.indexing {
			c.indexing = true
			copies := make([]row, len(rows))
			for i, r := range rows {
				copies[i] = *r
			}
			go c.readAddresses(context.WithoutCancel(ctx), client, conn, copies)
		}
	}
	for _, r := range rows {
		live := c.live[r.Type+"/"+r.VMID]
		r.IPs, r.MACs, r.Stale = union(r.Fixed, live.ips), union(r.MACs, live.macs), []string{}
		if live.stale {
			r.Stale = live.ips
		}
	}
	return first
}

func union(a, b []string) []string {
	out := []string{}
	for _, s := range slices.Concat(a, b) {
		addNew(&out, s)
	}
	return out
}

func (c *fleet) readAddresses(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, rows []row) {
	c.mu.Lock()
	before := maps.Clone(c.live) // forget may change it
	c.mu.Unlock()
	gt := &gate{until: time.Now().Add(startProbes)}
	found, _ := all(rows, func(r row) (*address, error) {
		return c.readAddress(ctx, client, conn, r, before[r.Type+"/"+r.VMID], gt), nil
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	live, there := map[string]address{}, map[string]bool{}
	for i, r := range rows {
		key := r.Type + "/" + r.VMID
		there[key] = true
		if found[i] != nil {
			live[key] = *found[i]
		}
	}
	maps.DeleteFunc(c.probed, func(key string, _ time.Time) bool { return !there[key] })
	c.live, c.indexed, c.indexing = live, time.Now(), false
}

// readAddress asks a running guest for its addresses. When it does not answer,
// or has none yet, the last known ones stay, marked stale.
func (c *fleet) readAddress(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, r row, before address, gt *gate) *address {
	last := func() *address {
		if before.ips == nil || time.Since(before.seen) > addressFor {
			return nil
		}
		before.stale = true
		return &before
	}
	container := r.Type == "lxc"
	if r.Status != "running" || container && len(r.Fixed) > 0 || !container && !r.Agent {
		return last()
	}
	key, now := r.Type+"/"+r.VMID, time.Now()
	c.mu.Lock()
	recently := now.Sub(c.probed[key]) < probeEvery
	c.mu.Unlock()
	if recently {
		if before.ips == nil {
			return nil
		}
		return &before
	}
	g := r.guest()
	var cards []object
	err := c.run(ctx, g, gt, func() error {
		c.mu.Lock()
		c.probed[key] = now
		c.mu.Unlock()
		if !container {
			return c.inv.agents.result(ctx, client, conn, g, "network-get-interfaces", true, time.Time{}, &cards)
		}
		release, err := c.inv.agents.worker(ctx, g, time.Time{})
		if err != nil {
			return err
		}
		defer release()
		data, err := client.PVE(ctx, conn, proxmox.Request{Path: g.path("/interfaces")})
		if err != nil {
			return err
		}
		return json.Unmarshal(data, &cards)
	})
	ips, macs := liveAddresses(cards)
	if err != nil || len(ips) == 0 {
		return last()
	}
	return &address{ips: ips, macs: macs, seen: now}
}
