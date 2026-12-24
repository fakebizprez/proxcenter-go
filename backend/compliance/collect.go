package compliance

import (
	"context"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// objects returns the objects of a list, and nil for anything else.
func objects(v any) []object {
	items, isList := v.([]any)
	if !isList {
		return nil
	}
	found := []object{}
	for _, item := range items {
		if o, ok := item.(object); ok {
			found = append(found, o)
		}
	}
	return found
}

// atOnce runs f for every number below n, at most limit at the same time.
func atOnce(n, limit int, f func(i int)) {
	var all sync.WaitGroup
	slots := make(chan struct{}, limit)
	for i := range n {
		slots <- struct{}{}
		all.Go(func() {
			defer func() { <-slots }()
			f(i)
		})
	}
	all.Wait()
}

// target says what to collect: a connection of a tenant, or one node of it.
type target struct {
	tenant string
	conn   proxmox.Connection
	node   string // empty for all
	ssh    bool
	guests int // read at the same time
}

// collect reads all that the checks look at. An answer that fails counts as
// missing: the checks then say so, or judge the default.
func collect(ctx context.Context, k *api.Kit, t target) *evidence {
	get := func(path string) any {
		v, err := proxmox.Get[any](ctx, k.Proxmox, t.conn, path)
		if err != nil {
			return nil
		}
		return v
	}
	e := &evidence{details: map[string]nodeDetails{}, guests: map[string]guestDetails{}}
	list := func(path string) func() []object { return func() []object { return objects(get(path)) } }
	one := func(path string) func() []object {
		return func() []object {
			o, _ := get(path).(object)
			return []object{o}
		}
	}
	firewall, version := []object{}, []object{}
	reads := []struct {
		into *[]object
		read func() []object
	}{
		{&firewall, one("/cluster/firewall/options")}, {&version, one("/version")}, {&e.nodes, list("/nodes")}, {&e.users, list("/access/users?full=1")}, {&e.resources, list("/cluster/resources")},
		{&e.backupJobs, list("/cluster/backup")}, {&e.ha, list("/cluster/ha/resources")}, {&e.replication, list("/cluster/replication")}, {&e.pools, list("/pools")}, {&e.storages, list("/storage")},
		{&e.factors, list("/access/tfa")},
	}
	atOnce(len(reads), len(reads), func(i int) { *reads[i].into = reads[i].read() })
	e.firewall, e.version = firewall[0], version[0]
	if t.node != "" {
		here := func(o object) bool { return text(o, "node") == t.node }
		e.nodes, e.resources = where(e.nodes, here), where(e.resources, here)
	}

	var (
		mu     sync.Mutex
		all    sync.WaitGroup
		names  = e.nodeNames()
		guests = e.guestsOf("qemu", "lxc")
	)
	all.Go(func() {
		atOnce(len(names), max(1, len(names)), func(i int) {
			at := "/nodes/" + proxmox.Escape(names[i])
			var d nodeDetails
			d.subscription, _ = get(at + "/subscription").(object)
			d.repositories, _ = get(at + "/apt/repositories").(object)
			d.firewall, _ = get(at + "/firewall/options").(object)
			d.certificates = objects(get(at + "/certificates/info"))
			mu.Lock()
			defer mu.Unlock()
			e.details[names[i]] = d
		})
	})
	if t.ssh {
		e.shells = make([]shellNode, len(names))
		all.Go(func() {
			atOnce(len(names), max(1, len(names)), func(i int) { e.shells[i] = inspect(ctx, k, t.conn, names[i]) })
		})
	}
	all.Go(func() {
		atOnce(len(guests), t.guests, func(i int) {
			at := "/nodes/" + proxmox.Escape(loose.Text(guests[i]["node"])) + "/" + text(guests[i], "type") + "/" + proxmox.Escape(loose.Text(guests[i]["vmid"]))
			var g guestDetails
			g.firewall, _ = get(at + "/firewall/options").(object)
			for _, rule := range objects(get(at + "/firewall/rules")) {
				g.grouped = g.grouped || rule["type"] == "group"
			}
			g.config, _ = get(at + "/config").(object)
			mu.Lock()
			defer mu.Unlock()
			e.guests[guestKey(guests[i])] = g
		})
	})
	all.Wait()
	return e
}

// inspect reads the settings of a node over SSH.
func inspect(ctx context.Context, k *api.Kit, conn proxmox.Connection, node string) shellNode {
	n := shellNode{name: node}
	at, err := k.SSHNodes.Endpoint(ctx, nodessh.Connection{ID: conn.ID, BaseURL: conn.BaseURL, BehindProxy: conn.BehindProxy}, node)
	if err != nil {
		return n
	}
	r, err := k.SSH.Run(ctx, conn.ID, at.Target, nodessh.Command{Op: nodessh.OpCompliance, Line: auditCommand, AsAccount: true})
	if err == nil && r.Success && r.Output != "" {
		n.answered, n.sections = true, readSections(r.Output)
	}
	return n
}
