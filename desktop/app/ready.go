package app

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// need is what machines ask of the node they come to.
type need struct {
	from   client.Connection
	at     client.Way
	way    string
	system string // of one machine, or "" for several
	newest bool   // there is a Windows Server 2025

	converts bool // the guest gets the drivers of Proxmox
	adapter  string
	storage  string
	work     string  // the folder where disks wait on their way, "" for /tmp
	size     float64 // of all disks, 0 when nobody told
	used     float64 // of it, 0 when nobody told
}

// tools reports whether virt-v2v does the work.
func (n need) tools() bool {
	switch {
	case n.way == client.Warm:
		return false // that asks for its own
	case n.from.Kind == client.HyperV || n.from.Kind == client.Nutanix:
		return true
	case n.from.Way == "vcenter":
		return n.converts
	}
	return n.from.Kind == client.VMware && n.way == client.Offline && n.converts && isWindows(n.system) && n.from.SSH
}

var toolNames = map[string]string{"nbd-client": "nbd-client", "vddk-plugin": "the part of nbdkit that reads VMware", "vddk-lib": "the library OpenVDDK", "nbd-module": "the kernel module nbd", "nbdkit-nbd-plugin": "the part of nbdkit for nbd"}

func toolList(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = named(toolNames, n)
	}
	return strings.Join(out, ", ")
}

// installer installs software on nodes, after a question.
type installer struct {
	a    *App
	q    *question
	may  bool
	busy *ui.Signal[string] // what it does now
	done func()
}

func (a *App) installs(may bool, done func()) *installer {
	return &installer{a, questions(), may, ui.NewSignal(""), done}
}

const prepareWarm = "warm"

var installations = map[string]struct{ button, what, detail string }{
	prepareWarm:             {"Prepare the node", "Prepare %s for warm migrations?", "nbdkit and nbd-client come from Debian, and the library OpenVDDK from the internet. This can take some minutes."},
	client.InstallTools:     {"Install the tools", "Install the tools for conversions on %s?", "virt-v2v and what belongs to it come from Debian. This can take some minutes."},
	client.InstallConverter: {"Install a newer virt-v2v", "Install a newer virt-v2v on %s?", "It takes the place of the one of Debian, which does not know Windows Server 2025."},
	client.InstallDrivers:   {"Get the drivers", "Get the drivers for Windows on %s?", "The node downloads the image of the project virtio-win, about 700 MB."},
}

// hint offers to install what is missing.
func (i *installer) hint(level int, text, todo, what string, at client.Way) hint {
	h := hint{level: level, text: text, todo: todo}
	if !i.may {
		h.todo = strings.TrimSpace(todo + " Ask someone who may manage the node to install it on the page Preparation.")
		return h
	}
	h.fix, h.do = installations[what].button, func() { i.ask(what, at) }
	return h
}

func (i *installer) ask(what string, at client.Way) {
	v := installations[what]
	i.q.ask(strings.ReplaceAll(v.what, "%s", at.Node), v.detail+" The machines of the node run on.", func() {
		i.busy.Set("Software is being installed on " + at.Node + "…")
		on := i.a.client
		i.a.work(func(ctx context.Context) error {
			if what == prepareWarm {
				_, err := on.PrepareWarm(ctx, at)
				return err
			}
			if err := on.Install(ctx, at, what); err != nil || what != client.InstallDrivers {
				return err
			}
			return i.follow(ctx, on, at)
		}, func(err error) {
			i.busy.Set("")
			switch {
			case client.SignedOut(err):
				i.a.leave(sessionOver)
				return
			case err != nil:
				i.a.notify(err.Error())
			default:
				i.a.notify("It is installed on " + at.Node)
			}
			i.done()
		})
	})
}

// follow waits for a download that goes on at the node.
func (i *installer) follow(ctx context.Context, c *client.Client, at client.Way) error {
	for {
		p, err := c.DriverProgress(ctx, at)
		if err != nil || p.Done {
			return err
		}
		if p.Error != "" {
			return &client.Error{Message: p.Error}
		}
		i.a.post(func() { i.busy.Set("The drivers are on their way to " + at.Node + ": " + itoa(int(p.Percent)) + " %") })
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// state shows what it does.
func (i *installer) state() {
	ui.Show(func() bool { return i.busy.Get() != "" }, func() { ui.Text(i.busy).Style(muted) })
}

// roomHint says whether disks fit on a storage.
func roomHint(r client.Room) hint {
	switch {
	case r.Error != "":
		return hint{level: look, text: "The storage " + r.Storage + " did not say how much is free: " + r.Error}
	case !r.Enough:
		return hint{level: stop, text: r.Storage + " has " + size(r.Free) + " free, and the disks need " + size(r.Need) + ".", todo: "Choose another storage, or leave a disk out."}
	}
	return hint{text: r.Storage + " has room: " + size(r.Free) + " free, and the disks need " + size(r.Need) + "."}
}

// nodeHints says whether a node has and reaches what a way needs. It only
// looks.
func nodeHints(ctx context.Context, c *client.Client, n need, i *installer) (out []hint, err error) {
	add := func(level int, text, todo string) { out = append(out, hint{level: level, text: text, todo: todo}) }
	node := n.at.Node
	if n.way == client.Warm {
		w, err := c.WarmNode(ctx, n.at, n.adapter, "", 0)
		if err != nil {
			return nil, err
		}
		return warmHints(w, n, i), nil
	}
	if n.from.Way == "vcenter" && n.way == client.Offline && n.at.Machine != "" {
		d, err := c.Download(ctx, n.at)
		switch {
		case err != nil:
			return nil, err
		case d.Status == "blocked":
			add(stop, cmp.Or(d.Message, node+" does not reach the host that gives out the disks."), "Open port 443 from the node to the hosts of the vCenter.")
		case d.Status == "error":
			add(look, "Nobody could tell whether the node reaches the disks: "+cmp.Or(d.Error, "no reason told"), "")
		case d.Status == "ok":
			add(fine, node+" reaches the disks through the vCenter.", "")
		}
	}
	if !n.tools() {
		return out, nil
	}
	t, err := c.NodeTools(ctx, n.at, n.size, "")
	if err != nil {
		return nil, err
	}
	return append(out, toolHints(t, n, i)...), nil
}

// toolHints words what a node has for a conversion with virt-v2v.
func toolHints(t client.NodeTools, n need, i *installer) (out []hint) {
	node := n.at.Node
	if !t.SSH {
		return []hint{{level: stop, text: "The server does not get into " + node + " over SSH.", todo: "Look under Connections, where Check shows why. " + first(t.Problems)}}
	}
	windows := n.system == "" || isWindows(n.system)
	var missing []string
	for _, v := range []struct {
		has  bool
		name string
	}{{t.Converter, "virt-v2v"}, {t.Pipe, "pv"}, {t.NBDCopy, "nbdcopy"}, {t.NBDKit, "nbdkit"}, {t.Firmware, "the UEFI firmware"}, {t.Guest || !windows, "the helper for Windows"}, {t.NTFS || !windows, "the reader of compressed Windows disks"}} {
		if !v.has {
			missing = append(missing, v.name)
		}
	}
	if len(missing) > 0 {
		out = append(out, i.hint(stop, node+" lacks tools for the conversion: "+strings.Join(missing, ", ")+".", "", client.InstallTools, n.at))
	} else {
		out = append(out, hint{text: node + " has the tools for the conversion."})
	}
	if windows && !t.Drivers {
		level, text := stop, node+" lacks the drivers that a Windows gets for Proxmox."
		if n.system == "" {
			level = look
		}
		out = append(out, i.hint(level, text, "", client.InstallDrivers, n.at))
	}
	out = append(out, converterHints(t.About, n, i)...)

	folder, free := cmp.Or(n.work, "/tmp"), t.Free
	if p := pick(t.Places, func(p client.WorkFolder) string { return p.Path }, n.work); p != nil {
		free = p.Free
	}
	least := n.size
	if n.used > 0 {
		least = min(n.used, n.size)
	}
	text := folder + " on " + node + " has " + size(free) + " free, and the disks wait there on their way."
	switch {
	case n.size == 0 || free >= n.size:
	case free < least:
		out = append(out, hint{level: stop, text: text, todo: "They need " + size(least) + ". Choose a larger folder under Machine."})
	default:
		out = append(out, hint{level: look, text: text, todo: "They need up to " + size(n.size) + ". A larger folder under Machine is safer."})
	}
	return out
}

func converterHints(v *client.Converter, n need, i *installer) []hint {
	if !v.Old() || !n.newest {
		return nil
	}
	const text = "The virt-v2v of the node does not know Windows Server 2025, which gets no drivers then."
	if v.Backport {
		return []hint{i.hint(look, text, "", client.InstallConverter, n.at)}
	}
	return []hint{{level: look, text: text, todo: "Install the VirtIO drivers in it afterwards."}}
}

// warmHints words whether a node is ready for a warm migration.
func warmHints(w client.WarmNode, n need, i *installer) (out []hint) {
	add := func(level int, text, todo string) { out = append(out, hint{level: level, text: text, todo: todo}) }
	node := n.at.Node
	switch {
	case w.OK:
		add(fine, node+" has the tools for a warm migration.", "")
	case w.Unsupported:
		add(stop, "Warm migrations need Proxmox VE 9 on "+node+".", "Update the node, choose another, or take another way.")
	case w.Outdated:
		out = append(out, i.hint(stop, node+" has another release of OpenVDDK than ProxCenter uses.", "", prepareWarm, n.at))
	case w.Installable && len(w.Missing) > 0:
		out = append(out, i.hint(stop, node+" lacks tools for a warm migration: "+toolList(w.Missing)+".", "", prepareWarm, n.at))
	case len(w.Missing) > 0:
		add(stop, node+" lacks tools for a warm migration: "+toolList(w.Missing)+".", "Run on the node: apt install nbdkit nbd-client libnbd-bin")
	default:
		add(stop, cmp.Or(w.Error, node+" did not say whether it is ready."), "")
	}
	if v := w.Source; v != nil && v.Message != "" {
		level := look
		if v.Blocked {
			level = stop
		}
		add(level, v.Message, "")
	}
	if v := w.Copy; v != nil {
		switch {
		case v.OK:
			add(fine, node+" reaches the source at "+v.Address+".", "")
		case v.VCenter != nil && !v.VCenter.Open:
			todo := "Open port 443 from the node to it."
			if !v.VCenter.Resolved {
				todo = "The node does not know its name. Add it to the name server of the node or to its /etc/hosts."
			}
			add(stop, node+" does not reach the vCenter "+v.VCenter.Host+".", todo)
		default:
			var closed []string
			for port, open := range v.Ports {
				if !open {
					closed = append(closed, port)
				}
			}
			slices.Sort(closed)
			text := node + " does not reach the source at " + cmp.Or(v.Address, "its address")
			if len(closed) > 0 {
				text += ", port " + strings.Join(closed, " and ")
			} else if v.Error != "" {
				text += ": " + v.Error
			}
			add(stop, text+".", "Open the firewall and the route from the node, or copy through another network card of the host.")
		}
	}
	if !n.converts {
		return out
	}
	lacks, windows := w.Conversion.Linux, n.system == "" || isWindows(n.system)
	if windows {
		lacks = w.Conversion.Windows
	}
	drivers := func(name string) bool { return strings.Contains(name, "VirtIO") }
	if v := slices.DeleteFunc(slices.Clone(lacks), drivers); len(v) > 0 {
		out = append(out, i.hint(look, node+" cannot give the guest the drivers of Proxmox. It keeps its old hardware then.", "It lacks "+strings.Join(v, ", ")+".", client.InstallTools, n.at))
	}
	if slices.ContainsFunc(lacks, drivers) {
		out = append(out, i.hint(look, node+" lacks the drivers that a Windows gets for Proxmox.", "", client.InstallDrivers, n.at))
	}
	if len(lacks) == 0 && w.Conversion.Error == "" {
		add(fine, node+" can give the guest the drivers of Proxmox.", "")
	}
	out = append(out, converterHints(w.Conversion.About, n, i)...)
	if v := w.Conversion.Space; v != nil && !v.OK {
		add(look, v.Folder+" on "+node+" has "+size(v.Free)+" free, and a conversion needs "+size(v.Need)+".", "Make room there. Otherwise the guest keeps its old hardware.")
	}
	return out
}

// cpuHint says whether a node can give a type of processor.
func cpuHint(kind string, el10 bool, node string, all []client.CPULevel) []hint {
	level := map[string]int{"": 2, "x86-64-v2-AES": 2, "x86-64-v2": 2, "x86-64-v3": 3, "x86-64-v4": 4}[kind]
	at := pick(all, func(v client.CPULevel) string { return v.Node }, node)
	switch {
	case el10 && level == 2:
		return []hint{{level: look, text: "Its system does not start with a processor type older than x86-64-v3.", todo: "Choose x86-64-v3 or host under Machine."}}
	case at == nil || at.Level == nil:
		return nil
	case el10 && kind == "host" && *at.Level < 3:
		return []hint{{level: stop, text: "The processor of " + node + " is too old for its system, which needs x86-64-v3.", todo: "Choose another node."}}
	case level > *at.Level:
		return []hint{{level: stop, text: "The processor of " + node + " cannot give the type " + cmp.Or(kind, "x86-64-v2-AES") + ".", todo: "Choose another type or another node."}}
	}
	return nil
}
