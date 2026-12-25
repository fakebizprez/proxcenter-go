package changelog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// object is a part of the configuration of a cluster.
type object struct {
	Kind, ID, Name, Node string
	Fields               map[string]string
}

type key struct{ kind, id string }

// reading is what a cluster answered. A kind that is not in kinds could not be
// read, and neither could the objects in unread.
type reading struct {
	kinds   map[string]bool
	objects map[key]object
	unread  map[key]bool
	tasks   []tenant.Row
}

func (r *reading) add(o object) { r.objects[key{o.Kind, o.ID}] = o }

// hidden are fields whose text may be a secret.
var hidden = regexp.MustCompile(`(?i)pass|secret|private|^description$|(^|[-_a-z])keys?$|token$`)

const mark = "sha256:"

// idle are fields that change by themselves, by kind. "" is for every kind.
var idle = map[string][]string{
	"":        {"digest", "pending"},
	"guest":   {"lock", "meta", "parent", "smbios1", "vmgenid", "snapshots", "snaptime", "vmstate", "running-nets-host-mtu", "runningmachine", "runningcpu"},
	"network": {"active", "exists", "priority"},
	"ha":      {"status", "request", "node", "quorate"},
	"backup":  {"next-run"},
	"storage": {"digest"},
}

// fieldsOf writes a row as texts, without what changes by itself.
func fieldsOf(kind string, row tenant.Row, without ...string) map[string]string {
	out := map[string]string{}
	for k, v := range row {
		if v == nil || slices.Contains(idle[""], k) || slices.Contains(idle[kind], k) || slices.Contains(without, k) {
			continue
		}
		text := loose.Text(v)
		switch v.(type) {
		case map[string]any, []any:
			raw, err := json.Marshal(v) // the keys are in order
			if err != nil {
				continue
			}
			text = string(raw)
		}
		out[k] = guard(k, text)
	}
	return out
}

func guard(field, text string) string {
	if !hidden.MatchString(field) {
		return text
	}
	sum := sha256.Sum256([]byte(text))
	return mark + hex.EncodeToString(sum[:8])
}

// rule writes a rule of a firewall as one line.
func rule(row tenant.Row) string {
	head := []string{loose.Text(row["type"]), loose.Text(row["action"])}
	if on, ok := loose.Numeric(row["enable"]); !ok || on == 0 {
		head = append([]string{"(off)"}, head...)
	}
	for _, k := range []string{"macro", "iface", "source", "dest", "proto", "sport", "dport", "icmp-type", "log", "comment"} {
		if v := row[k]; v != nil && loose.Text(v) != "" {
			head = append(head, k+"="+loose.Text(v))
		}
	}
	return strings.Join(head, " ")
}

func rules(rows []tenant.Row) string {
	lines := make([]string, len(rows))
	for i, r := range rows {
		lines[i] = rule(r)
	}
	return strings.Join(lines, "\n")
}

type reader struct {
	client *proxmox.Client
	conn   proxmox.Connection
}

func get[T any](ctx context.Context, r reader, path string) (T, error) {
	return proxmox.Get[T](ctx, r.client, r.conn, path)
}

const atOnce = 4 // questions to one cluster

// read asks a cluster for its configuration. It fails only when the list of
// guests does not come.
func (r reader) read(ctx context.Context) (*reading, error) {
	resources, err := get[[]tenant.Row](ctx, r, "/cluster/resources")
	if err != nil {
		return nil, err
	}
	out := &reading{kinds: map[string]bool{}, objects: map[key]object{}, unread: map[key]bool{}}
	if tasks, err := get[[]tenant.Row](ctx, r, "/cluster/tasks"); err == nil {
		out.tasks = tasks
	}
	r.lists(ctx, out)

	var (
		mu    sync.Mutex
		work  sync.WaitGroup
		slots = make(chan struct{}, atOnce)
	)
	do := func(f func()) {
		slots <- struct{}{}
		work.Go(func() { defer func() { <-slots }(); f() })
	}
	out.kinds["guest"], out.kinds["network"], out.kinds["dns"] = true, true, true
	for _, row := range resources {
		switch row["type"] {
		case "qemu", "lxc":
			do(func() {
				o, err := r.guest(ctx, row)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					out.unread[key{"guest", loose.Text(row["vmid"])}] = true
					return
				}
				out.add(o)
			})
		case "node":
			name := loose.Text(row["node"])
			do(func() {
				networks, first := get[[]tenant.Row](ctx, r, "/nodes/"+url.PathEscape(name)+"/network")
				dns, second := get[tenant.Row](ctx, r, "/nodes/"+url.PathEscape(name)+"/dns")
				mu.Lock()
				defer mu.Unlock()
				if first != nil {
					out.unread[key{"network", name + "/"}] = true
				}
				for _, n := range networks {
					iface := loose.Text(n["iface"])
					out.add(object{"network", name + "/" + iface, iface, name, fieldsOf("network", n, "iface")})
				}
				if second != nil {
					out.unread[key{"dns", name}] = true
				} else {
					out.add(object{"dns", name, name, name, fieldsOf("dns", dns)})
				}
			})
		}
	}
	work.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err // half a reading says nothing
	}
	return out, nil
}

func (r reader) guest(ctx context.Context, row tenant.Row) (object, error) {
	id, node := loose.Text(row["vmid"]), loose.Text(row["node"])
	path := "/nodes/" + url.PathEscape(node) + "/" + loose.Text(row["type"]) + "/" + url.PathEscape(id)
	config, err := get[tenant.Row](ctx, r, path+"/config")
	if err != nil {
		return object{}, err
	}
	o := object{"guest", id, loose.Text(row["name"]), node, fieldsOf("guest", config)}
	o.Fields["node"] = node
	if pool := row["pool"]; pool != nil {
		o.Fields["pool"] = loose.Text(pool)
	}
	fire, err := get[[]tenant.Row](ctx, r, path+"/firewall/rules")
	if err != nil {
		return object{}, err
	}
	if len(fire) > 0 {
		o.Fields["firewall rules"] = rules(fire)
	}
	return o, nil
}

// lists reads what is there once for the whole cluster.
func (r reader) lists(ctx context.Context, out *reading) {
	list := func(kind, path string, id func(tenant.Row) string) {
		rows, err := get[[]tenant.Row](ctx, r, path)
		if err != nil {
			return
		}
		out.kinds[kind] = true
		for _, row := range rows {
			name := id(row)
			for n := 2; ; n++ { // two rules can be the same
				if _, twice := out.objects[key{kind, name}]; !twice {
					break
				}
				name = fmt.Sprintf("%s (%d)", id(row), n)
			}
			out.add(object{kind, name, name, "", fieldsOf(kind, row, "pos")})
		}
	}
	by := func(field string) func(tenant.Row) string {
		return func(row tenant.Row) string { return loose.Text(row[field]) }
	}
	one := func(kind, path, name string) {
		if row, err := get[tenant.Row](ctx, r, path); err == nil {
			out.kinds[kind] = true
			out.add(object{kind, "", name, "", fieldsOf(kind, row)})
		}
	}
	list("storage", "/storage", by("storage"))
	list("pool", "/pools", by("poolid"))
	list("backup", "/cluster/backup", by("id"))
	list("ha", "/cluster/ha/resources", by("sid"))
	list("user", "/access/users?full=1", by("userid"))
	list("group", "/access/groups", by("groupid"))
	list("role", "/access/roles", by("roleid"))
	list("permission", "/access/acl", func(row tenant.Row) string {
		return fmt.Sprintf("%s has %s on %s", loose.Text(row["ugid"]), loose.Text(row["roleid"]), loose.Text(row["path"]))
	})
	list("firewall-rule", "/cluster/firewall/rules", rule)
	list("firewall-alias", "/cluster/firewall/aliases", by("name"))
	one("options", "/cluster/options", "Datacenter")
	one("firewall-options", "/cluster/firewall/options", "Datacenter")
	r.inside(ctx, out, "firewall-group", "/cluster/firewall/groups", "group", func(rows []tenant.Row) (string, string) { return "rules", rules(rows) })
	r.inside(ctx, out, "firewall-set", "/cluster/firewall/ipset", "name", func(rows []tenant.Row) (string, string) {
		var all []string
		for _, row := range rows {
			text := loose.Text(row["cidr"])
			if loose.Truthy(row["nomatch"]) {
				text = "!" + text
			}
			all = append(all, text)
		}
		slices.Sort(all)
		return "addresses", strings.Join(all, "\n")
	})
}

// inside reads a list whose entries have a list of their own.
func (r reader) inside(ctx context.Context, out *reading, kind, path, id string, write func([]tenant.Row) (field, text string)) {
	rows, err := get[[]tenant.Row](ctx, r, path)
	if err != nil {
		return
	}
	out.kinds[kind] = true
	for _, row := range rows {
		name := loose.Text(row[id])
		all, err := get[[]tenant.Row](ctx, r, path+"/"+url.PathEscape(name))
		if err != nil {
			out.unread[key{kind, name}] = true
			continue
		}
		o := object{kind, name, name, "", fieldsOf(kind, row)}
		field, text := write(all)
		o.Fields[field] = text
		out.add(o)
	}
}

// field is one value that changed. Before is empty for a new one, and After
// for one that went. Hidden says that both are left out.
type field struct {
	Key    string `json:"key"`
	Before string `json:"before"`
	After  string `json:"after"`
	Hidden bool   `json:"hidden,omitempty"`
}

func compare(before, after map[string]string) []field {
	all := map[string]bool{}
	for k := range before {
		all[k] = true
	}
	for k := range after {
		all[k] = true
	}
	out := []field{}
	for _, k := range slices.Sorted(maps.Keys(all)) {
		f := field{Key: k, Before: before[k], After: after[k]}
		if f.Before == f.After {
			continue
		}
		if strings.HasPrefix(f.Before, mark) || strings.HasPrefix(f.After, mark) {
			f = field{Key: k, Hidden: true}
		}
		out = append(out, f)
	}
	return out
}
