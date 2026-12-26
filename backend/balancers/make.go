package balancers

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

const makeRun = "balancer-make"

// The steps of making a balancer. Its tenant reads their titles.
const (
	stepAddresses = "addresses"
	stepMachines  = "machines"
	stepStart     = "start"
	stepConfigure = "configure"
)

var makeSteps = []k8sruns.Step{{Key: stepAddresses, Title: "Addresses"}, {Key: stepMachines, Title: "Machines"}, {Key: stepStart, Title: "Start"}, {Key: stepConfigure, Title: "Configuration"}}

func addMaking(k *api.Kit) {
	addChanging(k)
	addRenewing(k)
	addDeleting(k)
	k8sruns.Of(k).Add(makeRun, k8sruns.Kind{Do: makeBalancer, Resumes: true, Row: rowOf("create")})
}

// rowOf writes how the work on a balancer ended into the log of its tenant, in our words.
func rowOf(action string) func(*k8sruns.Run, string, error) audit.Entry {
	return func(r *k8sruns.Run, status string, err error) audit.Entry {
		var id string
		_ = r.Plan(&id)
		e := audit.Entry{Action: action + ".end", Category: "balancer", ResourceType: "balancer", ResourceID: id, ResourceName: r.Target, Details: object{"result": status}}
		if err != nil {
			e.Details["step"] = stoppedAt(r)
			e.Error = "The work on it did not get to its end"
		}
		return e
	}
}

func makeBalancer(r *k8sruns.Run, step string) error {
	w, ctx, done, err := workOf(r)
	if err != nil {
		return err
	}
	defer done()
	switch step {
	case stepAddresses:
		return w.addresses(ctx)
	case stepMachines:
		for at := range w.Machines {
			if err := r.Check(); err != nil {
				return err
			}
			if err := w.machine(ctx, at); err != nil {
				return err
			}
		}
	case stepStart:
		for i := range w.machines {
			if err := w.start(ctx, &w.machines[i]); err != nil {
				return err
			}
		}
	case stepConfigure:
		return w.begin(ctx)
	}
	return nil
}

// label is what the list of addresses says about those of a balancer.
func label(name string) string { return "Load balancer " + name }

// addresses gives the balancer its two private addresses. Each belongs to a hardware
// address that was stored before, so one that was given already is found again.
func (w *work) addresses(ctx context.Context) error {
	f, err := w.field(ctx)
	if err != nil {
		return err
	}
	subnet, err := ipam.ByBridge(ctx, w.DB, w.conn.ID, f.Bridge)
	if err != nil {
		return err
	}
	if subnet == nil {
		return errors.New("The addresses of the network are not managed here any more")
	}
	used, err := f.typedIn(ctx)
	if err != nil {
		return err
	}
	for _, ip := range f.DNS { // for the guest that is to have it
		used[ip] = true
	}
	for i := range w.Corners {
		c := &w.Corners[i]
		if c.Address, err = w.reserve(ctx, f, subnet, c.MAC, used); err != nil {
			return err
		}
		if _, err := w.DB.Exec(ctx, `UPDATE balancers SET address_`+corners[i]+` = $2 WHERE id = $1`, w.ID, c.Address.String()); err != nil {
			return fmt.Errorf("store an address of a balancer: %w", err)
		}
		used[c.Address] = true
	}
	w.say("It has the private addresses %s and %s.", w.Corners[0].Address, w.Corners[1].Address)
	return nil
}

func (w *work) reserve(ctx context.Context, f *field, subnet *ipam.Subnet, mac string, used map[netip.Addr]bool) (netip.Addr, error) {
	for _, g := range f.given {
		if g.VMID == 0 && strings.EqualFold(g.MAC, mac) {
			return g.Address, nil
		}
		used[g.Address] = true
	}
	for ip := f.Range.Addr().Next(); f.Range.Contains(ip); ip = ip.Next() {
		if used[ip] || !f.forGuests(ip) {
			continue
		}
		err := w.claim(ctx, subnet, ipam.Card{MAC: mac, Want: ip.String()})
		if no := (*ipam.Taken)(nil); errors.As(err, &no) {
			used[ip] = true
			continue
		}
		return ip, err
	}
	return netip.Addr{}, ipam.ErrFull
}

// claim reserves one address for a card of the balancer. It is an *ipam.Taken when somebody
// has it.
func (w *work) claim(ctx context.Context, subnet *ipam.Subnet, card ipam.Card) error {
	name := label(w.Name)
	card.Host = &name
	pool := ipam.Pool{DB: w.DB, Proxmox: w.Proxmox, Conn: w.conn, Room: walls.Room(w.Kit, w.conn)}
	_, _, err := pool.Reserve(ctx, subnet, card)
	return err
}

// typedIn returns the addresses that nobody gave out, and that somebody uses all the same:
// those that containers have in their configuration, and those that were typed in as
// targets.
func (f *field) typedIn(ctx context.Context) (map[netip.Addr]bool, error) {
	out := map[netip.Addr]bool{}
	for _, g := range f.guests {
		if g.Type != "lxc" {
			continue
		}
		config, err := f.config(ctx, g)
		if err != nil {
			return nil, fmt.Errorf("cannot tell which addresses are in use: %w", err)
		}
		for _, card := range marked.Cards(config) {
			if line := loose.Text(config[card]); marked.Bridge(line) == f.Bridge {
				if ip, err := netip.ParseAddr(ipam.StaticIP(line)); err == nil {
					out[ip] = true
				}
			}
		}
	}
	all, err := balancersOf(ctx, f.kit.DB, `WHERE b.network_id = $1`, f.ID)
	for _, b := range all {
		for _, l := range b.Listeners {
			for _, t := range l.Targets {
				out[t.Address] = true
			}
		}
	}
	return out, err
}

// name is that of a machine in Proxmox. It has nothing of the tenant.
func (b *balancer) machineName(at int) string {
	first, _, _ := strings.Cut(b.ID, "-")
	return "pxc-balancer-" + first + "-" + corners[at]
}

// machine makes the machine in a corner: the clone, its firewall, and its two cards. It is
// off all the time.
func (w *work) machine(ctx context.Context, at int) error {
	m, err := w.planned(ctx, at)
	if err != nil {
		return err
	}
	if err := w.cloned(ctx, m); err != nil {
		return err
	}
	if err := w.fence(ctx, m); err != nil {
		return err
	}
	if err := w.shape(ctx, m); err != nil {
		return err
	}
	guest := walls.Guest{Conn: w.conn, Kind: "qemu", Node: m.Node, VMID: m.VMID}
	if err := walls.Allow(ctx, w.Kit, guest, "net0", walls.For{Kind: walls.Balancer, ID: w.ID}, single(w.Corners[at].Address)); err != nil {
		return err
	}
	if err := w.plug(ctx, m, portsOf(w.Listeners)); err != nil {
		return err
	}
	w.say("The machine %d on %s has its firewall and its cards.", m.VMID, m.Node)
	return nil
}

// planned returns the row of the machine in a corner. It is there before the machine,
// because the mark has its id.
func (w *work) planned(ctx context.Context, at int) (*machine, error) {
	if m := w.inCorner(at); m != nil {
		return m, nil
	}
	f, err := w.field(ctx)
	if err != nil {
		return nil, err
	}
	templates, err := templatesOf(ctx, w.DB, `WHERE connection_id = $1`, w.conn.ID)
	if err != nil {
		return nil, err
	}
	fit, err := w.platform.standing(ctx, w.Kit, w.conn, templates, f.Bridge)
	if err != nil {
		return nil, err
	}
	site, err := publicips.SiteOf(ctx, w.DB, w.PublicIP)
	if err != nil {
		return nil, err
	}
	node, err := w.choose(ctx, slices.DeleteFunc(fit, func(node string) bool { return slices.Contains(site.MissingOn, node) }))
	if err != nil {
		return nil, err
	}
	from, _ := templateFor(templates, node)
	m := machine{ID: ids.UUID(), Balancer: w.ID, Corner: corners[at], Connection: w.conn.ID, Node: node, Name: w.machineName(at), Template: from.ID, Size: w.Size, State: making, Ports: []int{}}
	if _, err := w.DB.Exec(ctx, `INSERT INTO balancer_machines (id, balancer_id, place, connection_id, node, vmid, name, template_id, size, state, created_at) VALUES ($1, $2, $3, $4, $5, 0, $6, $7, $8, $9, $10)`,
		m.ID, m.Balancer, m.Corner, m.Connection, m.Node, m.Name, m.Template, m.Size, m.State, now()); err != nil {
		return nil, fmt.Errorf("store a machine of a balancer: %w", err)
	}
	w.machines = append(w.machines, m)
	return &w.machines[len(w.machines)-1], nil
}

// standing returns the nodes where a machine could stand: they are on, have a template,
// and reach the network of the tenant.
func (p *platform) standing(ctx context.Context, k *api.Kit, conn proxmox.Connection, templates []template, bridge string) (out []string, err error) {
	up, err := online(ctx, k, conn)
	if err != nil {
		return nil, err
	}
	for _, node := range p.Nodes {
		if _, has := templateFor(templates, node); !has || !up[node] {
			continue
		}
		bridges, err := proxmox.Get[[]struct{ Iface string }](ctx, k.Proxmox, conn, "/nodes/"+proxmox.Escape(node)+"/network?type=any_bridge")
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(bridges, func(b struct{ Iface string }) bool { return b.Iface == bridge }) {
			out = append(out, node)
		}
	}
	return out, nil
}

// choose takes a node where the other machine is not, and then the one with the fewest
// machines of balancers.
func (w *work) choose(ctx context.Context, fit []string) (string, error) {
	if len(fit) == 0 {
		return "", errors.New("No node for balancers is on and has a template, the network of the tenant and the public one")
	}
	count := map[string]int{}
	rows, err := w.DB.Query(ctx, `SELECT node, count(*) FROM balancer_machines WHERE connection_id = $1 GROUP BY node`, w.conn.ID)
	if err != nil {
		return "", fmt.Errorf("count the machines of balancers: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var node string
		var n int
		if err := rows.Scan(&node, &n); err != nil {
			return "", err
		}
		count[node] = n
	}
	for _, m := range w.machines {
		count[m.Node] += 1 << 20
	}
	return slices.MinFunc(fit, func(a, b string) int { return cmp.Compare(count[a], count[b]) }), rows.Err()
}

// cloned makes sure that the machine is there and is ours, and stores by what it is known.
// Proxmox gives a clone an identifier of its own.
func (w *work) cloned(ctx context.Context, m *machine) error {
	made := m.made(w.conn)
	var config object
	if m.VMID != 0 {
		var err error
		if config, err = settled(w.run, made); errors.Is(err, marked.ErrForeign) && m.UUID == "" {
			w.warn("Another machine has the number %d by now, so ours gets a new one.", m.VMID)
		} else if err != nil {
			return err
		}
	}
	if config == nil && m.UUID != "" {
		return fmt.Errorf("The machine %d was there and is gone, so the balancer has to be deleted", m.VMID)
	}
	if config == nil {
		var err error
		if config, err = w.clone(ctx, m, made); err != nil {
			return err
		}
	}
	m.Node = made.Node
	if m.UUID == "" {
		if m.UUID = marked.Identity(config); m.UUID == "" {
			return fmt.Errorf("The machine %d has no identifier (smbios1), so it could not be told from another one", m.VMID)
		}
	}
	return m.store(ctx, w.DB, `uuid = $2, node = $3`, m.UUID, m.Node)
}

// source is the template of a machine. Another machine may have its number by now, and
// that one must not be copied.
func (w *work) source(ctx context.Context, m *machine) (template, error) {
	all, err := templatesOf(ctx, w.DB, `WHERE connection_id = $1`, w.conn.ID)
	if err != nil {
		return template{}, err
	}
	from, there := templateFor(all, m.Node)
	if !there {
		return from, fmt.Errorf("There is no template for %s", m.Node)
	}
	at := marked.Machine{Conn: w.conn, Kind: "qemu", Node: from.Node, Number: from.VMID}
	config, err := at.Config(ctx, w.Proxmox)
	if err != nil {
		return from, err
	}
	if config == nil || !isOn(config["template"]) || !marked.Same(strings.ToLower(from.uuid), marked.Identity(config)) {
		return from, fmt.Errorf("The template %d on %s is not the one that was made or named for balancers any more", from.VMID, from.Node)
	}
	return from, nil
}

func (w *work) clone(ctx context.Context, m *machine, made *marked.Machine) (object, error) {
	from, err := w.source(ctx, m)
	if err != nil {
		return nil, err
	}
	if from.ID != m.Template {
		if err := m.store(ctx, w.DB, `template_id = $2`, from.ID); err != nil {
			return nil, err
		}
		m.Template = from.ID
	}
	ask := func() (string, error) {
		form := proxmox.Form{{"newid", strconv.Itoa(made.Number)}, {"name", m.Name}, {"full", "1"}, {"pool", w.platform.Pool}, {"storage", w.platform.Storage},
			{"description", made.Mark.Notes("ProxCenter made this machine for a load balancer of a tenant, and looks after it.", "")}}
		if from.Node != m.Node {
			form.Add("target", m.Node)
		}
		raw, err := w.Proxmox.PVE(ctx, w.conn, proxmox.Request{Method: http.MethodPost, Path: fmt.Sprintf("/nodes/%s/qemu/%d/clone", proxmox.Escape(from.Node), from.VMID), Body: form})
		var task string
		if err == nil {
			_ = json.Unmarshal(raw, &task)
		}
		return task, err
	}
	made.Node = from.Node // where the task runs
	task, sent, err := made.Make(ctx, w.Proxmox, w.platform.First, marked.CloneTask("qemu"), from.VMID, func(number int) error {
		m.VMID = number
		return m.store(ctx, w.DB, `vmid = $2`, number)
	}, ask)
	made.Node = m.Node
	if err != nil && !sent {
		return nil, err
	}
	if err != nil {
		w.warn("Proxmox did not answer whether it makes the machine %d. Looking for it.", m.VMID)
	} else if err := marked.Wait(ctx, w.Proxmox, w.conn, from.Node, task); err != nil {
		return nil, err
	}
	config, err := settled(w.run, made)
	if err == nil && config == nil {
		err = errors.New("Proxmox did not make the machine")
	}
	if err != nil {
		return nil, err
	}
	w.say("Made the machine %d on %s from the template %d.", m.VMID, made.Node, from.VMID)
	return config, nil
}

// Our rules carry this mark, so that people see whose they are.
const ruleMark = "[pc-balancer]"

// allowed are the rules at the private card: the two machines hear each other, and
// HAProxy reaches the network of the tenant. All else is refused, both ways.
func allowed(peer netip.Addr, network netip.Prefix) (out []proxmox.Form) {
	for _, r := range [][4]string{{"in", "vrrp", "source", peer.String()}, {"out", "vrrp", "dest", peer.String()}, {"out", "tcp", "dest", network.String()}} {
		out = append(out, proxmox.Form{{"type", r[0]}, {"action", "ACCEPT"}, {"enable", "1"}, {"iface", "net0"}, {"proto", r[1]}, {r[2], r[3]}, {"comment", ruleMark}})
	}
	return out
}

// closed are the options of the firewall of a machine.
var closed = proxmox.Form{{"enable", "1"}, {"policy_in", "DROP"}, {"policy_out", "DROP"}, {"dhcp", "0"}}

// settling is how long a change without an answer may still go on. Tests make it shorter.
var settling = firewall.Settling

// fence switches the firewall of a machine on and brings its rules to ours. A template of
// the provider may have had others. Those of walls and of public addresses stay.
func (w *work) fence(ctx context.Context, m *machine) error {
	f, err := w.field(ctx)
	if err != nil {
		return err
	}
	path := firewall.GuestPath("qemu", m.Node, strconv.Itoa(m.VMID))
	want := allowed(w.Corners[1-m.at()].Address, f.Range)
	is := func(r object, form proxmox.Form) bool {
		for _, f := range form {
			if loose.Text(r[f[0]]) != f[1] {
				return false
			}
		}
		return true
	}
	err = firewall.Change(ctx, w.Proxmox, w.conn, settling, func(ctx context.Context) (*firewall.Write, error) {
		options, err := proxmox.Get[object](ctx, w.Proxmox, w.conn, path+"/options")
		if err != nil {
			return nil, err
		}
		if !is(options, closed) {
			return firewall.Put(path+"/options", closed, loose.Text(options["digest"])), nil
		}
		rules, err := proxmox.Get[[]object](ctx, w.Proxmox, w.conn, path+"/rules")
		if err != nil {
			return nil, err
		}
		for i, r := range slices.Backward(rules) {
			comment := strings.TrimSpace(loose.Text(r["comment"]))
			if strings.HasPrefix(comment, held.Mark) || strings.HasPrefix(comment, walls.Mark) {
				continue
			}
			at := slices.IndexFunc(want, func(form proxmox.Form) bool { return is(r, form) })
			if at < 0 || slices.ContainsFunc(rules[:i], func(r object) bool { return is(r, want[at]) }) {
				return firewall.Delete(path+"/rules/"+strconv.Itoa(i), loose.Text(r["digest"])), nil
			}
		}
		for _, form := range want {
			if !slices.ContainsFunc(rules, func(r object) bool { return is(r, form) }) {
				return firewall.Post(path+"/rules", form, ""), nil
			}
		}
		return nil, nil
	})
	firewall.Changed(w.Kit, w.conn, "qemu", strconv.Itoa(m.VMID))
	return err
}

// shape gives a machine its size, and its card on the network of the tenant. That card
// has no gateway: only the machine with the public address has a way out, and there. The
// cards that a template of the provider had go.
func (w *work) shape(ctx context.Context, m *machine) error {
	f, err := w.field(ctx)
	if err != nil {
		return err
	}
	size, known := sizeOf(m.Size)
	if !known {
		return fmt.Errorf("there is no size %q", m.Size)
	}
	config, err := w.ours(ctx, m)
	if err != nil {
		return err
	}
	public, err := held.On(ctx, w.DB, w.conn.ID, "qemu", m.VMID)
	if err != nil {
		return err
	}
	if public != nil && !public.Of(config) {
		public = nil // of another machine that had the number
	}
	others := func(config object) (out []string) {
		for key := range config {
			n, isCard := strings.CutPrefix(key, "net")
			if !isCard {
				n, isCard = strings.CutPrefix(key, "ipconfig")
			}
			if isCard && n != "0" && strings.Trim(n, "0123456789") == "" && (public == nil || "net"+n != public.Card) {
				out = append(out, key)
			}
		}
		slices.Sort(out)
		return out
	}
	c := w.Corners[m.at()]
	want := proxmox.Form{{"cores", strconv.Itoa(size.Cores)}, {"sockets", "1"}, {"memory", strconv.Itoa(size.Memory)}, {"onboot", "1"}, {"tags", marked.Mark{Kind: marked.Balancer}.Tag()},
		{"net0", "virtio=" + c.MAC + ",bridge=" + f.Bridge + ",firewall=1"}, {"ipconfig0", "ip=" + netip.PrefixFrom(c.Address, f.Range.Bits()).String()}}
	form := slices.Clone(want)
	if gone := others(config); len(gone) > 0 {
		form.Add("delete", strings.Join(gone, ","))
	}
	return m.made(w.conn).Write(ctx, w.Proxmox, form, func(config map[string]any) bool {
		return len(others(config)) == 0 && !slices.ContainsFunc(want, func(f [2]string) bool { return loose.Text(config[f[0]]) != f[1] })
	})
}

// start starts a machine and waits until its guest agent answers.
func (w *work) start(ctx context.Context, m *machine) error {
	if _, err := w.ours(ctx, m); err != nil {
		return err
	}
	if err := m.made(w.conn).Start(ctx, w.Proxmox); err != nil {
		return err
	}
	_, agent := w.box(m)
	if err := w.run.Until(patience, pause, fmt.Sprintf("The guest agent of the machine %d on %s did not answer", m.VMID, m.Node), func() (bool, error) { return agent.Ping(ctx) == nil, nil }); err != nil {
		return err
	}
	w.say("The machine %d on %s has started.", m.VMID, m.Node)
	return nil
}
