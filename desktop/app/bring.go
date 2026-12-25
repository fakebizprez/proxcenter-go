package app

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// inFiles are the storages that hold disks as files, which a warm migration
// cannot write to.
var inFiles = []string{"dir", "nfs", "cifs", "glusterfs", "btrfs", "cephfs"}

// offered is a storage as one node sees it.
type offered struct {
	name, kind string
	free       float64
}

// ground is what a node offers to a machine that comes to it.
type ground struct {
	storages []offered
	bridges  []string
	maps     []client.NetworkMap // stored for this source and cluster
	levels   []client.CPULevel
	folders  []client.WorkFolder
	missing  []string // what could not be read
}

// wishes are the choices that one machine and a batch have in common.
type wishes struct {
	a      *App
	from   client.Connection
	places map[string][2]string
	labels []string
	ground *ui.Signal[ground]

	way, place, storage, bridge, vlan, macs *ui.Signal[string]
	cpu, other, work, adapter               *ui.Signal[string]
	start, convert, qcow2                   *ui.Signal[bool]
	byHand                                  *ui.Signal[int]
	pause, every                            *ui.Signal[string] // minutes
	pace                                    *pace
}

const (
	asSource, asUsual, another = "keep", "usual", "another"
	usualFolder                = "/tmp"
)

func (a *App) wishing(from client.Connection, by string) *wishes {
	text := func(v string) *ui.Signal[string] { return ui.NewSignal(v) }
	w := &wishes{a: a, from: from, ground: ui.NewSignalFunc(ground{}, nil),
		way: text(by), place: text(""), storage: text(""), bridge: text(""), vlan: text(""), macs: text(asSource),
		cpu: text(asUsual), other: text(""), work: text(usualFolder), adapter: text(asUsual),
		start: ui.NewSignal(false), convert: ui.NewSignal(true), qcow2: ui.NewSignal(false), byHand: ui.NewSignal(0),
		pause: text(""), every: text(""), pace: newPace(nil)}
	w.places, w.labels = a.nodesUp()
	w.place.Set(first(w.labels))
	return w
}

func (w *wishes) warm() bool { return w.way.Get() == client.Warm }

// converting reports whether the way can give the guest the drivers of Proxmox,
// and leaves the choice to the user.
func (w *wishes) converting() bool {
	return w.warm() || w.way.Get() == client.Offline && w.from.Kind == client.VMware
}

// converts reports whether the guest gets them. Where the user has no choice,
// it does if the way can.
func (w *wishes) converts() bool { return !w.converting() || w.convert.Get() }

// usable lists the storages that the way can write to, the emptiest first.
func (w *wishes) usable() []offered {
	out := slices.DeleteFunc(slices.Clone(w.ground.Get().storages), func(v offered) bool { return w.warm() && slices.Contains(inFiles, v.kind) })
	slices.SortStableFunc(out, func(a, b offered) int { return cmp.Compare(b.free, a.free) })
	return out
}

func (w *wishes) storageNames() (out []client.Named) {
	for _, v := range w.usable() {
		out = append(out, client.Named{ID: v.name, Name: v.name + ", " + size(v.free) + " free"})
	}
	return out
}

func (w *wishes) onFiles() bool {
	v := pick(w.ground.Get().storages, func(v offered) string { return v.name }, w.storage.Get())
	return v != nil && slices.Contains(inFiles, v.kind)
}

// survey reads what the chosen node offers, each time another is chosen.
func (w *wishes) survey() {
	ui.DynamicOn(w.place.Get, func(label string) {
		at := w.places[label]
		l := just(w.a, 0, func(ctx context.Context, c *client.Client) (g ground, err error) {
			all, _, err := c.Storages(ctx)
			if err != nil {
				return g, err
			}
			way, names := client.Way{Target: at[0], Node: at[1]}, map[string]float64{}
			for _, v := range all {
				if v.On(at[0], at[1]) && slices.Contains(v.Content, client.Disks) {
					names[v.Name] = 0
				}
			}
			if len(names) > 0 { // the list counts what all nodes have together
				rooms, err := c.Rooms(ctx, way, names)
				if err != nil {
					return g, err
				}
				for _, r := range rooms {
					g.storages = append(g.storages, offered{r.Storage, r.Kind, r.Free})
				}
			}
			note := func(what string, err error) {
				if err != nil {
					g.missing = append(g.missing, what+": "+err.Error())
				}
			}
			g.bridges, err = c.Bridges(ctx, at[0], at[1])
			note("the networks of the node", err)
			if own, err := c.Networks(ctx, at[0]); err == nil { // not everyone may see them
				for _, v := range own.VNets {
					g.bridges = append(g.bridges, v.ID)
				}
			}
			if w.from.Kind == client.VMware {
				g.maps, err = c.NetworkMaps(ctx, w.from.ID, at[0])
				note("the stored networks", err)
			}
			g.levels, err = c.CPULevels(ctx, way)
			note("the processors", err)
			if t, err := c.NodeTools(ctx, way, 0, ""); err == nil {
				g.folders = t.Places
			}
			return g, nil
		})
		ui.Show(func() bool { return l.problem.Get() != "" }, func() { ui.Text(l.problem).Style(warning, s.Padding(8, 12)) })
		ui.WatchFunc(l.list.Get, func(got, _ []ground) {
			if len(got) > 0 {
				w.ground.Set(got[0])
			}
		}, nil)
	})
	// A choice that the node or the way does not offer gives way to one it does.
	ui.WatchFunc(func() []client.Named { return w.storageNames() }, func(all, _ []client.Named) {
		if len(all) > 0 && !slices.ContainsFunc(all, func(n client.Named) bool { return n.ID == w.storage.Peek() }) {
			w.storage.Set(all[0].ID)
		}
	}, slices.Equal)
	ui.WatchFunc(func() []string { return w.ground.Get().bridges }, func(all, _ []string) {
		if len(all) > 0 && !slices.Contains(all, w.bridge.Peek()) {
			w.bridge.Set(all[0])
		}
	}, slices.Equal)
}

// tagOf reads a VLAN, 0 for none.
func tagOf(text string) (int, bool) {
	n, ok := whole(text)
	if n == nil {
		return 0, ok
	}
	return *n, ok && *n >= 1 && *n <= 4094
}

func (w *wishes) plan() (p client.MigrationPlan, problem string) {
	at := w.places[w.place.Get()]
	p = client.MigrationPlan{Source: w.from.ID, Target: at[0], Storage: w.storage.Get(), Way: w.way.Get(), Start: w.start.Get(), Bridge: w.bridge.Get(), MACs: w.macs.Get(), QCOW2: w.qcow2.Get() && w.onFiles()}
	say := func(wrong bool, text string) {
		if wrong && problem == "" {
			problem = text
		}
	}
	say(at[1] == "", "No node is up.")
	say(p.Storage == "" && w.ground.Get().storages == nil, "Looking at what the node offers…")
	say(p.Storage == "", "Choose where the disks go. "+map[bool]string{true: "A warm migration needs a storage with block devices, such as LVM, ZFS or Ceph.", false: ""}[p.Way == client.Warm])
	var ok bool
	p.VLAN, ok = tagOf(w.vlan.Get())
	say(!ok, "A VLAN is a number from 1 to 4094.")
	switch kind := w.cpu.Get(); kind {
	case asUsual:
	case another:
		p.CPU = strings.TrimSpace(w.other.Get())
		say(p.CPU == "", "Fill in the processor type.")
	default:
		p.CPU = kind
	}
	if w.converting() {
		v := w.convert.Get()
		p.Convert = &v
	}
	if p.Way != client.Warm {
		if v := w.work.Get(); v != usualFolder {
			p.Work = v
		}
		return p, problem
	}
	p.Cutover = []string{"manual", "auto"}[w.byHand.Get()]
	for _, n := range []struct {
		text *ui.Signal[string]
		to   *int
	}{{w.pause, &p.Downtime}, {w.every, &p.Interval}} {
		v, ok := whole(n.text.Get())
		say(!ok || v != nil && (*v < 1 || *v > 1440), "Minutes are whole numbers from 1 to 1440.")
		if ok && v != nil {
			*n.to = *v * 60
		}
	}
	if v := w.adapter.Get(); v != asUsual {
		p.Adapter = v
	}
	var wrong string
	p.Limit, wrong = w.pace.value()
	say(wrong != "", wrong)
	return p, problem
}

// wayView chooses how the machines come over.
func (w *wishes) wayView() {
	ui.RadioGroup(func() {
		for _, v := range waysFrom(w.from) {
			ui.Radio(w.way, v.id, v.name)
			ui.Text(v.about).Style(muted, s.Padding(0, 0, 6, 24))
		}
	}).Label("Way")
}

func (w *wishes) placeView(label string) {
	ui.Field(label, func() { ui.Select(w.place, w.labels).Style(wide) })
	choice("Storage of the disks", w.storage, w.storageNames)()
	ui.Show(func() bool { return w.onFiles() && w.way.Get() != client.BootOver }, func() {
		ui.Checkbox(w.qcow2, "Rewrite the disks as qcow2 at the end")
		ui.Text("This storage takes snapshots only of qcow2. Rewriting can take hours, needs the room twice, and the machine can run meanwhile.").Style(muted)
	})
	ui.Show(func() bool { return len(w.ground.Get().missing) > 0 }, func() {
		ui.Text(func() string { return "Not everything could be read: " + strings.Join(w.ground.Get().missing, ", ") }).Style(warning)
	})
}

func (w *wishes) bridges() (out []client.Named) {
	for _, v := range w.ground.Get().bridges {
		out = append(out, client.Named{ID: v, Name: v})
	}
	return out
}

func (w *wishes) networkView() {
	beside(choice("Network", w.bridge, w.bridges), func() { ui.Field("VLAN", func() { ui.TextInput(w.vlan).Placeholder("none") }) })
	choice("Addresses of the cards", w.macs, func() []client.Named {
		return []client.Named{{ID: asSource, Name: "As at the source"}, {ID: "regenerate", Name: "New ones"}}
	})()
}

var processorKinds = []client.Named{{ID: asUsual, Name: "x86-64-v2-AES, fits nearly every node"}, {ID: "x86-64-v3", Name: "x86-64-v3, for newer systems such as RHEL 10"}, {ID: "x86-64-v4", Name: "x86-64-v4"}, {ID: "host", Name: "host, as the node, and then moves only between equal nodes"}, {ID: another, Name: "Another"}}

// runView has what concerns the new machine and the way it takes.
func (w *wishes) runView() {
	choice("Processor type", w.cpu, func() []client.Named { return processorKinds })()
	ui.Show(func() bool { return w.cpu.Get() == another }, func() {
		ui.Field("Its name in QEMU", func() { ui.TextInput(w.other).Placeholder("EPYC-Milan") })
	})
	ui.Checkbox(w.start, "Start it at the end")
	ui.Show(w.converting, func() {
		ui.Checkbox(w.convert, "Give the guest the drivers of Proxmox")
		ui.Text(func() string {
			if w.warm() {
				return "Its disks and network are fast then. This makes the pause at the end some minutes longer."
			}
			return "Its disks and network are fast then."
		}).Style(muted)
	})
	ui.Show(func() bool { return !w.warm() }, func() {
		choice("Folder of the node for work in progress", w.work, func() []client.Named {
			out := []client.Named{{ID: usualFolder, Name: usualFolder}}
			for _, v := range w.ground.Get().folders {
				if v.Path != usualFolder {
					out = append(out, client.Named{ID: v.Path, Name: v.Path + ", " + size(v.Free) + " free"})
				}
			}
			return out
		})()
	})
}

// warmView has what only a warm migration asks.
func (w *wishes) warmView(adapters func()) {
	ui.Text("When to cut over").Style(section)
	ui.Segmented(w.byHand, "When I say so", "By itself").Label("Cutover")
	ui.Text(func() string {
		if w.byHand.Get() == 0 {
			return "The copy is kept up to date until you cut over. You can start a test machine from it before."
		}
		return "The source is shut down as soon as the pause would be short enough."
	}).Style(muted)
	beside(func() { ui.Field("Longest pause in minutes", func() { ui.TextInput(w.pause).Placeholder("5") }) }, func() {
		ui.Field("Copy changes every … minutes", func() { ui.TextInput(w.every).Placeholder("as set for the source") })
	})
	ui.Text("Speed of the copy").Style(section)
	w.pace.view()
	if adapters != nil {
		adapters()
	}
}

// one is the form for one machine.
type one struct {
	*wishes
	m     client.ForeignDetail
	cards []client.ForeignCard
	disks []*diskForm
	nics  []*cardForm

	vmid, cores, sockets, memory, files *ui.Signal[string]
	keys                                *ui.Signal[bool]
}

type diskForm struct {
	label, detail string
	size          float64
	take          *ui.Signal[bool]
	storage, bus  *ui.Signal[string]
}

type cardForm struct {
	client.ForeignCard
	bridge, vlan, address, mac, model *ui.Signal[string]
}

const together = "together" // a disk goes where the others go

// usualWay is what a machine starts with in the form.
func usualWay(from client.Connection, m client.Foreign) string {
	if m.Status == "running" && slices.ContainsFunc(waysFrom(from), func(w way) bool { return w.id == client.Warm }) {
		return client.Warm
	}
	return client.Offline
}

func (a *App) formFor(from client.Connection, m client.ForeignDetail) *one {
	o := &one{wishes: a.wishing(from, usualWay(from, m.Foreign)), m: m, vmid: ui.NewSignal(""), cores: ui.NewSignal(""), sockets: ui.NewSignal(""), memory: ui.NewSignal(""), files: ui.NewSignal(""), keys: ui.NewSignal(true)}
	if m.EL10 {
		o.cpu.Set("x86-64-v3")
	}
	for _, d := range m.Disks {
		o.disks = append(o.disks, &diskForm{d.Label, unlessRef(d.File), d.Size, ui.NewSignal(true), ui.NewSignal(together), ui.NewSignal(asUsual)})
	}
	if o.cards = cardsOf(m); from.Kind == client.VMware {
		for _, c := range o.cards {
			o.nics = append(o.nics, &cardForm{c, ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(asSource), ui.NewSignal(""), ui.NewSignal(asUsual)})
		}
	}
	return o
}

var macForm = regexp.MustCompile(`^([0-9A-Fa-f][02468ACEace])([:-][0-9A-Fa-f]{2}){5}$`)

func (o *one) wanted() (out client.Migrate, problem string) {
	p, problem := o.plan()
	out = client.Migrate{MigrationPlan: p, Machine: o.m.ID, Name: o.m.Name, Node: o.places[o.place.Get()][1], Datacenter: o.m.Datacenter, Cluster: o.m.Cluster, Host: o.m.Host}
	say := func(wrong bool, text string) {
		if wrong && problem == "" {
			problem = text
		}
	}
	number := func(text string, least, most int, wrong string) int {
		n, ok := whole(text)
		if n == nil {
			say(!ok, wrong)
			return 0
		}
		say(!ok || *n < least || *n > most, wrong)
		return *n
	}
	out.VMID = number(o.vmid.Get(), 100, 999999999, "A machine number is from 100 to 999999999.")
	if o.from.Kind == client.HyperV {
		for line := range strings.Lines(o.files.Get()) {
			if line = strings.TrimSpace(line); line != "" {
				say(!strings.HasPrefix(line, "/mnt/hyperv/"), "The files of the disks begin with /mnt/hyperv/, where the node opens the share.")
				out.Files = append(out.Files, line)
			}
		}
	}
	if o.from.Kind != client.VMware {
		return out, problem
	}
	hardware := client.SizeWish{Cores: number(o.cores.Get(), 1, 128, "Cores are from 1 to 128."), Sockets: number(o.sockets.Get(), 1, 4, "Sockets are from 1 to 4."), MemoryMB: number(o.memory.Get(), 16, 4194304, "Memory is a whole number of MB, at least 16.")}
	if no := false; o.uefi() && !o.keys.Get() {
		hardware.Keys = &no
	}
	if hardware != (client.SizeWish{}) {
		out.Size = &hardware
	}
	for i, d := range o.disks {
		v := client.DiskWish{Index: i, Exclude: i > 0 && !d.take.Get()}
		if at := d.storage.Get(); !v.Exclude && at != together {
			v.Storage = at
		}
		if bus := d.bus.Get(); !v.Exclude && p.Way == client.Warm && bus != asUsual {
			v.Bus = bus
		}
		if v != (client.DiskWish{Index: i}) {
			out.Disks = append(out.Disks, v)
		}
	}
	out.Bridge, out.VLAN, out.MACs = "", 0, ""
	for i, c := range o.nics {
		v := client.CardWish{Index: i, Bridge: c.bridge.Get(), Address: c.address.Get()}
		var ok bool
		v.VLAN, ok = tagOf(c.vlan.Get())
		say(!ok, "A VLAN is a number from 1 to 4094.")
		say(v.Bridge == "", "Choose a network for each card.")
		if m := c.model.Get(); m != asUsual {
			v.Model = m
		}
		if v.Address == "custom" {
			v.MAC = strings.TrimSpace(c.mac.Get())
			say(!macForm.MatchString(v.MAC), "An address of a card looks like BC:24:11:12:34:56, and its second character is even.")
		}
		out.Cards = append(out.Cards, v)
	}
	return out, problem
}

func (o *one) uefi() bool { return strings.Contains(strings.ToLower(o.m.Firmware), "efi") }

// needs adds up what each storage gets, and what all disks have.
func (o *one) needs() (by map[string]float64, all float64) {
	by = map[string]float64{}
	for i, d := range o.disks {
		if i > 0 && !d.take.Get() {
			continue
		}
		at := d.storage.Get()
		if at == together {
			at = o.storage.Get()
		}
		if d.size > 0 && at != "" {
			by[at] += d.size
		}
		all += d.size
	}
	return by, all
}

// bringing is the page that brings one machine over.
func (a *App) bringing(h client.Held, from client.Connection, m client.Foreign, back func()) {
	l := just(a, 0, func(ctx context.Context, c *client.Client) (client.ForeignDetail, error) {
		return c.ForeignDetail(ctx, from, m.ID)
	})
	settled(l, func(d client.ForeignDetail) {
		a.formFor(from, withPlace(d, m)).view(h, back)
	})
	ui.Show(func() bool { return len(l.list.Get()) == 0 }, func() {
		ui.Row().Style(bar).Children(func() { ui.Button("Back").OnClick(back) })
	})
}

// withPlace adds what only the list of machines tells.
func withPlace(d client.ForeignDetail, m client.Foreign) client.ForeignDetail {
	d.Host, d.Cluster, d.Datacenter = cmp.Or(d.Host, m.Host), cmp.Or(d.Cluster, m.Cluster), cmp.Or(d.Datacenter, m.Datacenter)
	d.EL10, d.System, d.Used = d.EL10 || m.EL10, cmp.Or(d.System, m.System), cmp.Or(d.Used, m.Used)
	d.Tools, d.ToolsRun = cmp.Or(d.Tools, m.Tools), cmp.Or(d.ToolsRun, m.ToolsRun)
	return d
}

// halves puts a form beside what is known about it.
func halves(left, right func()) {
	ui.Row().Style(s.Grow(1), s.Basis(0), s.MinHeight(0), s.Align(s.Stretch), wide).Children(func() {
		ui.ScrollView().Style(s.Grow(3), s.Basis(0), s.Padding(4, 16, 24, 12), s.Gap(10), s.Align(s.Stretch)).Children(left)
		ui.ScrollView().Style(s.Grow(2), s.Basis(0), s.Padding(4, 12, 24, 16), s.Gap(10), s.Align(s.Stretch), s.Background(s.Palette.Surface)).Children(right)
	})
}

// review shows what was found before the start. key has all choices it depends
// on: with each change of them, known tells at once what the app sees itself,
// and look asks the server. free reports whether nothing stops the start.
func (a *App) review(may bool, key func() string, known func() []hint, look func(*installer) func(context.Context, *client.Client) ([]hint, error)) (free func() bool) {
	again := func() {}
	i := a.installs(may, func() { again() })
	open := ui.NewSignal(false)
	ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
		ui.Text("Before the start").Style(section, push)
		ui.Button("Check again").OnClick(func() { again() })
	})
	i.state()
	ui.DynamicOn(key, func(string) {
		open.Set(false)
		l := load(a, 0, ui.Untrack(func() func(context.Context, *client.Client) ([]hint, error) { return look(i) }))
		again = l.again
		all := ui.NewMemoFunc(func() []hint { return slices.Concat(known(), l.list.Get()) }, nil)
		// The server looks once more at the start, so a check that failed does
		// not hold the user up.
		ui.Watch(func() bool { return !l.first.Get() && worst(all.Get()) < stop }, func(is, _ bool) { open.Set(is) })
		ui.Show(l.first.Get, func() { ui.Text("Looking at the node…").Style(muted) })
		ui.Show(func() bool { return l.problem.Get() != "" }, func() {
			ui.Text(func() string { return "Not everything could be checked: " + l.problem.Get() }).Style(warning)
		})
		ui.Dynamic(func() { hinting(all.Get()) })
	})
	return open.Get
}

func (o *one) key() string {
	by, all := o.needs()
	return fmt.Sprint(o.way.Get(), o.place.Get(), o.work.Get(), o.adapter.Get(), o.convert.Get(), by, all)
}

func (o *one) known() []hint {
	d := o.m
	d.Disks = slices.Clone(d.Disks)
	for i := len(d.Disks) - 1; i > 0; i-- {
		if !o.disks[i].take.Get() {
			d.Disks = slices.Delete(d.Disks, i, i+1)
		}
	}
	out := standing(o.from, d, o.way.Get(), o.converts())
	kind := o.cpu.Get()
	switch kind {
	case asUsual:
		kind = ""
	case another:
		kind = strings.TrimSpace(o.other.Get())
	}
	return append(out, cpuHint(kind, d.EL10, o.places[o.place.Get()][1], o.ground.Get().levels)...)
}

func (o *one) look(i *installer) func(context.Context, *client.Client) ([]hint, error) {
	at := o.places[o.place.Get()]
	by, all := o.needs()
	n := need{from: o.from, at: client.Way{Source: o.from.ID, Machine: o.m.ID, Target: at[0], Node: at[1]}, way: o.way.Get(), system: o.m.System, newest: strings.Contains(o.m.System, "2025"), converts: o.converts(), work: o.work.Get(), size: all, used: o.m.Used}
	if v := o.adapter.Get(); v != asUsual {
		n.adapter = v
	}
	if n.work == usualFolder {
		n.work = ""
	}
	return func(ctx context.Context, c *client.Client) (out []hint, err error) {
		if at[1] == "" {
			return nil, nil
		}
		if all == 0 {
			out = append(out, hint{level: look, text: "Nobody told how large its disks are.", todo: "Look yourself whether they fit on the storage."})
		}
		if len(by) > 0 {
			rooms, err := c.Rooms(ctx, n.at, by)
			if err != nil {
				return nil, err
			}
			for _, r := range rooms {
				out = append(out, roomHint(r))
			}
		}
		more, err := nodeHints(ctx, c, n, i)
		return append(out, more...), err
	}
}

func (o *one) view(h client.Held, back func()) {
	a, tab, q := o.a, ui.NewSignal(0), questions()
	var free func() bool
	start := func() {
		p := ui.Untrack(func() client.Migrate { p, _ := o.wanted(); return p })
		begin := func() {
			id := ""
			a.change("“"+o.m.Name+"” is on its way", func(ctx context.Context, c *client.Client) (err error) { id, err = c.Migrate(ctx, p); return err }, func() { a.goTo("migrations", id) })
		}
		if title, detail := loses(o.from, p.Way, o.m.Name, o.m.Status != "stopped"); title != "" {
			q.ask(title, detail, begin)
			return
		}
		begin()
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text("Bring “" + o.m.Name + "” over").Style(title)
		ui.Text(func() string { _, problem := o.wanted(); return cmp.Or(problem, "from "+o.from.Name) }).Style(muted, push, single)
		ui.PrimaryButton("Start").Disabled(func() bool { _, problem := o.wanted(); return problem != "" || !free() }).OnClick(start)
	})
	names := []string{"Where to", "Disks", "Network", "Machine"}
	panels := []func(){o.whereView, o.diskView, o.cardView, o.machineView}
	o.survey()
	ui.WatchFunc(func() ground { return o.ground.Get() }, func(g, _ ground) { o.settle(g) }, nil)
	var adapters func()
	if o.from.Kind == client.VMware && h.Has("connection.manage") {
		adapters = o.adapterView
	}
	panels[0] = func() {
		o.whereView()
		ui.Show(o.warm, func() { o.warmView(adapters) })
	}
	halves(func() {
		ui.Tabs(tab, names...)
		ui.TabPanels(tab, panels...).Style(s.Gap(10), s.Align(s.Stretch))
	}, func() { free = a.review(h.Has("node.manage"), o.key, o.known, o.look) })
}

// loses says what is lost when machines come over in a way while they run, or
// nothing.
func loses(from client.Connection, way, name string, runs bool) (title, detail string) {
	if !runs {
		return "", ""
	}
	name = "“" + name + "”"
	switch {
	case way == client.Offline && from.Kind == client.VMware && from.Way != "vcenter":
		return "Turn " + name + " off and bring it over?", "It is turned off at once, as if its power went. What it has not written to its disks yet is lost."
	case way == client.Live:
		return "Bring " + name + " over while it runs?", "What it writes from now on until the copy is done is lost. It is turned off then."
	case way == client.BootOver:
		return "Turn " + name + " off and start it in Proxmox?", "It is turned off, and starts in Proxmox from its disks at the source. From then on what it writes changes those disks. If the connection to the source breaks before they are copied, the machine stops."
	}
	return "", ""
}

// goTo opens a page with a migration or a batch.
func (a *App) goTo(page, id string) {
	a.followed = id
	a.page.Set(page)
}

// settle fits the choices for single disks and cards to what a node offers.
func (o *one) settle(g ground) {
	for _, d := range o.disks {
		if at := d.storage.Peek(); at != together && !slices.ContainsFunc(g.storages, func(v offered) bool { return v.name == at }) {
			d.storage.Set(together)
		}
	}
	for _, c := range o.nics {
		if slices.Contains(g.bridges, c.bridge.Peek()) {
			continue
		}
		c.bridge.Set(first(g.bridges))
		if m := pick(g.maps, func(m client.NetworkMap) string { return m.Source }, c.Network); m != nil && slices.Contains(g.bridges, m.Bridge) {
			c.bridge.Set(m.Bridge)
			c.vlan.Set("")
			if m.VLAN != 0 {
				c.vlan.Set(itoa(m.VLAN))
			}
		}
	}
}

func (o *one) whereView() {
	o.wayView()
	o.placeView("Node")
}

func (o *one) diskView() {
	if o.from.Kind == client.HyperV {
		ui.Text("The host tells which files the machine has. If it does not, write them here, one on each line, as the node sees them.").Style(muted)
		ui.Field("Files of the disks", func() {
			ui.TextArea(o.files).Placeholder(cmp.Or(strings.Join(o.m.Mounts, "\n"), "/mnt/hyperv/web/web.vhdx")).Style(s.Height(80), wide)
		})
	}
	if len(o.disks) == 0 {
		ui.Text("All disks of the machine come over.").Style(muted)
	}
	vmware := o.from.Kind == client.VMware
	for i, d := range o.disks {
		ui.Column().Style(s.Gap(6), s.Padding(0, 0, 10), s.Align(s.Stretch)).Children(func() {
			label := d.label + ", " + orDash(d.size)
			if i == 0 || !vmware {
				ui.Text(label).Style(s.FontWeight(s.Bold))
			} else {
				ui.Checkbox(d.take, label)
			}
			if d.detail != "" {
				ui.Text(d.detail).Style(muted, s.BreakAll(true))
			}
			if !vmware {
				return
			}
			ui.Show(func() bool { return d.take.Get() }, func() {
				beside(choice("Storage of "+d.label, d.storage, func() []client.Named {
					return append([]client.Named{{ID: together, Name: "With the others"}}, o.storageNames()...)
				}), func() {
					ui.Show(o.warm, func() {
						choice("Bus of "+d.label, d.bus, func() []client.Named {
							return []client.Named{{ID: asUsual, Name: "As fits the system"}, {ID: "scsi", Name: "SCSI, needs the drivers"}, {ID: "sata", Name: "SATA, works everywhere"}}
						})()
					})
				})
			})
			ui.Show(func() bool { return !d.take.Get() }, func() { ui.Text("It stays at the source, and the new machine does not have it.").Style(muted) })
		})
	}
	if vmware && len(o.disks) > 1 {
		ui.Text("The first disk always comes over, because the machine starts from it.").Style(muted)
	}
}

func (o *one) cardView() {
	if o.from.Kind != client.VMware {
		ui.Text("All network cards go to this network.").Style(muted)
		o.networkView()
		return
	}
	if len(o.nics) == 0 {
		ui.Text("The machine has no network card.").Style(muted)
	}
	for _, c := range o.nics {
		ui.Column().Style(s.Gap(6), s.Padding(0, 0, 10), s.Align(s.Stretch)).Children(func() {
			ui.Text(c.Label + ", on " + cmp.Or(c.Network, "no network")).Style(s.FontWeight(s.Bold))
			ui.Text(strings.Trim(c.MAC+", "+c.Type, ", ")).Style(muted)
			beside(choice("Network of "+c.Label, c.bridge, o.bridges), func() { ui.Field("VLAN of "+c.Label, func() { ui.TextInput(c.vlan).Placeholder("none") }) })
			beside(choice("Address of "+c.Label, c.address, func() []client.Named {
				return []client.Named{{ID: asSource, Name: "As at the source"}, {ID: "regenerate", Name: "A new one"}, {ID: "custom", Name: "This one"}}
			}), choice("Kind of "+c.Label, c.model, func() []client.Named {
				return []client.Named{{ID: asUsual, Name: "As fits the system"}, {ID: "virtio", Name: "VirtIO"}, {ID: "e1000", Name: "Intel E1000"}, {ID: "e1000e", Name: "Intel E1000E"}, {ID: "vmxnet3", Name: "VMXNET3"}, {ID: "rtl8139", Name: "Realtek 8139"}}
			}))
			ui.Show(func() bool { return c.address.Get() == "custom" }, func() {
				ui.Field("New address of "+c.Label, func() { ui.TextInput(c.mac).Placeholder("BC:24:11:12:34:56") })
			})
		})
	}
}

func (o *one) machineView() {
	ui.Field("Number", func() { ui.TextInput(o.vmid).Placeholder("the next free one") })
	if o.from.Kind == client.VMware {
		cores, sockets := o.m.CPUs, max(o.m.Sockets, 1)
		beside(func() {
			ui.Field("Cores", func() { ui.TextInput(o.cores).Placeholder(amount(cmp.Or(o.m.PerSocket, cores/sockets))) })
		},
			func() { ui.Field("Sockets", func() { ui.TextInput(o.sockets).Placeholder(amount(sockets)) }) },
			func() { ui.Field("Memory in MB", func() { ui.TextInput(o.memory).Placeholder(amount(o.m.Memory)) }) })
	}
	o.runView()
	if o.from.Kind == client.VMware && o.uefi() {
		ui.Checkbox(o.keys, "Its firmware knows the keys of Microsoft")
		ui.Text("Secure Boot needs them. Turn it off for a system that is signed with other keys, or with none.").Style(muted)
	}
}

// adapterView chooses the network card of the host that is read through.
func (o *one) adapterView() {
	type found struct {
		all   []client.CopyAdapter
		usual string
	}
	l := just(o.a, 0, func(ctx context.Context, c *client.Client) (f found, err error) {
		f.all, f.usual, err = c.CopyAdapters(ctx, o.from.ID, o.m.ID)
		return f, err
	})
	l.failed()
	choice("Read through this card of the host", o.adapter, func() []client.Named {
		out := []client.Named{{ID: asUsual, Name: "The usual one"}}
		for _, v := range l.now().all {
			if v.Address != "" {
				out = append(out, client.Named{ID: v.Device, Name: v.Device + ", " + v.Address + ", " + v.Group})
			}
		}
		return out
	})()
}
