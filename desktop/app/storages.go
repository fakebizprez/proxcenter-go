package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

func (a *App) storage() {
	opened, edited := ui.NewSignal[*client.Storage](nil), ui.NewSignal[*storageForm](nil)
	back := func() { opened.Set(nil); edited.Set(nil) }
	ui.Dynamic(func() {
		switch v, f := opened.Get(), edited.Get(); {
		case v != nil:
			a.contents(*v, back)
		case f != nil:
			a.storageForm(*f, back)
		default:
			tab := ui.NewSignal(0)
			ui.Row().Style(bar).Children(func() { ui.Text("Storage").Style(title) })
			ui.Tabs(tab, "Storages", "Devices").Style(s.Padding(0, 12))
			ui.TabPanels(tab, func() {
				a.storages(func(v client.Storage) { opened.Set(&v) }, func(f storageForm) { edited.Set(&f) })
			}, a.devices).Style(s.Grow(1), s.Align(s.Stretch))
		}
	})
}

func (a *App) storages(open func(client.Storage), edit func(storageForm)) {
	missing, search := ui.NewSignal(""), ui.NewSignal("")
	c := ui.Current()
	l := load(a, time.Minute, func(ctx context.Context, on *client.Client) ([]client.Storage, error) {
		all, late, err := on.Storages(ctx)
		c.Post(func() { missing.Set(strings.Join(late, ", ")) })
		return all, err
	})
	id := func(v client.Storage) string { return v.Cluster + "/" + v.Node + "/" + v.ID }
	list := ui.NewMemoFunc(func() (out []client.Storage) {
		for _, v := range l.list.Get() {
			if has(search.Get(), v.Name, v.Type, v.ClusterName, strings.Join(v.Content, " "), strings.Join(v.Nodes, " ")) {
				out = append(out, v)
			}
		}
		return out
	}, nil)
	chosen, gone, q := ui.NewSignal(""), losses(), questions()
	current := ui.NewMemoFunc(func() *client.Storage { return pick(list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	number := func(label string, value func([]client.Storage) string) {
		ui.Column().Style(tile).Children(func() {
			ui.Text(func() string { return value(l.list.Get()) }).Style(big).Label(label)
			ui.Text(label).Style(muted)
		})
	}
	ui.Row().Style(cards).Children(func() {
		number("Storages", func(all []client.Storage) string { return itoa(len(all)) })
		number("Free", func(all []client.Storage) string {
			free := 0.0
			for _, v := range all {
				free += max(0, v.Total-v.Used)
			}
			return size(free)
		})
		number("Used", func(all []client.Storage) string {
			used := 0.0
			for _, v := range all {
				used += v.Used
			}
			return size(used)
		})
		number("Almost full", func(all []client.Storage) string {
			n := 0
			for _, v := range all {
				if v.Percent >= 85 {
					n++
				}
			}
			return itoa(n)
		})
	})
	remove := func(v client.Storage) {
		var take func(force bool)
		take = func(force bool) {
			on := a.client
			a.work(func(ctx context.Context) error { return on.RemoveStorage(ctx, v.Cluster, v.Name, force) }, func(err error) {
				switch {
				case client.SignedOut(err):
					a.leave(sessionOver)
				case errors.Is(err, client.ErrUnread):
					q.ask("Remove it all the same?", err.Error()+". A guest that uses it would lose its disk until the storage is added again.", func() { take(true) })
				case err != nil:
					a.notify(err.Error())
				default:
					a.notify("“" + v.Name + "” is removed")
					l.again()
				}
			})
		}
		gone.Set(&loss{name: v.Name, what: "Remove “" + v.Name + "” from " + v.ClusterName + "?", label: "Remove it", mild: true, lost: "The cluster forgets the storage. What is on it stays there, and is there again when the storage is added again.", do: func() { take(false) }})
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Add a storage").Disabled(func() bool { return len(a.clusters()) == 0 }).OnClick(func() {
			edit(storageForm{cluster: ui.Untrack(a.clusters)[0].ID, kind: "nfs", plan: client.StoragePlan{Enabled: true}})
		})
		ui.Button("Open").Disabled(none).OnClick(func() { open(*current.Peek()) })
		ui.Button("Change").Disabled(func() bool { v := current.Get(); return v == nil || storageKinds[v.Type].fields == nil }).OnClick(func() {
			v, on := *current.Peek(), a.client
			var now map[string]client.Loose
			a.work(func(ctx context.Context) (err error) {
				now, err = on.StorageSettings(ctx, v.Cluster, v.Name)
				return err
			}, func(err error) {
				if err != nil {
					a.notify(err.Error())
					return
				}
				edit(formOf(v, now))
			})
		})
		ui.Button("Remove").Disabled(none).OnClick(func() { remove(*current.Peek()) })
		ui.Box().Style(push)
		ui.SearchField(search).Label("Search storages").Style(s.Width(180))
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Show(func() bool { return missing.Get() != "" }, func() {
		ui.Text(func() string { return "No answer from " + missing.Get() }).Style(warning, s.Padding(8, 12))
	})
	l.shows("No storage.")
	ui.Table(list, id, []ui.TableColumn{{Title: "Name", MinWidth: 130}, {Title: "Type", Width: 90}, {Title: "Cluster", Width: 110}, {Title: "Nodes", Width: 130}, {Title: "Used", Width: 150, Align: s.End}, {Title: "Full", Width: 110}, {Title: "Holds", MinWidth: 180}}, func(v client.Storage, col int) {
		if col == 5 {
			ui.Meter(min(1, v.Percent/100), 0, 1, nil).Label(fmt.Sprintf("%.0f %%", v.Percent)).Style(wide)
			return
		}
		nodes := strings.Join(v.Nodes, ", ")
		if v.Shared {
			nodes = "shared"
		}
		var content []string
		for _, c := range v.Content {
			content = append(content, holdsWord(c))
		}
		ui.Text([...]string{v.Name, v.Type, v.ClusterName, cmp.Or(nodes, v.Node), size(v.Used) + " of " + size(v.Total), "", strings.Join(content, ", ")}[col]).Style(single)
	}).Select(chosen).OnActivate(open).RowLabel(func(v client.Storage) string { return v.Name }).Label("Storage").Style(s.Grow(1))
}

// volumeKinds are the kinds of things on a storage, in the order of their tabs.
var volumeKinds = []client.Named{{ID: "", Name: "Everything"}, {ID: client.Disks, Name: "Disks"}, {ID: client.Roots, Name: "Disks of containers"}, {ID: "backup", Name: "Backups"}, {ID: client.Discs, Name: "Discs"}, {ID: client.Templates, Name: "Templates"}, {ID: client.Importable, Name: "To import"}, {ID: "snippets", Name: "Snippets"}}

// contents shows what is on a storage.
func (a *App) contents(v client.Storage, back func()) {
	nodes := v.Nodes
	if len(nodes) == 0 {
		nodes = []string{v.Node}
	}
	at := client.Shelf{Cluster: v.Cluster, Node: nodes[0], Storage: v.Name}
	if inv := a.inventory.Peek(); inv != nil { // one that is up can look
		for _, k := range inv.Clusters {
			for _, n := range k.Nodes {
				if k.ID == v.Cluster && n.Status == "online" && slices.Contains(nodes, n.Name) && (v.Shared || n.Name == v.Node) {
					at.Node = n.Name
				}
			}
		}
	}
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Volume, error) { return c.Contents(ctx, at) })
	kinds := slices.DeleteFunc(slices.Clone(volumeKinds), func(k client.Named) bool { return k.ID != "" && !slices.Contains(v.Content, k.ID) })
	kind, search := ui.NewSignal(0), ui.NewSignal("")
	list := ui.NewMemoFunc(func() (out []client.Volume) {
		for _, f := range l.list.Get() {
			if k := kinds[kind.Get()].ID; (k == "" || f.Kind == k) && has(search.Get(), f.ID, f.Notes, string(f.VMID)) {
				out = append(out, f)
			}
		}
		return out
	}, nil)
	id := func(f client.Volume) string { return f.ID }
	chosen, gone, task := ui.NewSignal(""), losses(), ui.NewSignal(taskRef{})
	current := ui.NewMemoFunc(func() *client.Volume { return pick(list.Get(), id, chosen.Get()) }, nil)
	a.taskDialog(task)
	ui.Watch(task.Get, func(now, _ taskRef) {
		if now.id == "" {
			l.again()
		}
	})
	follow := func(label string, f func(context.Context, *client.Client) (string, error), taken func()) {
		on, id := a.client, ""
		a.work(func(ctx context.Context) (err error) { id, err = f(ctx, on); return err }, func(err error) {
			if err != nil {
				a.notify(err.Error())
				return
			}
			taken()
			task.Set(taskRef{at.Cluster, at.Node, id, label})
		})
	}
	holds := func(kinds ...string) bool {
		return slices.ContainsFunc(kinds, func(k string) bool { return slices.Contains(v.Content, k) })
	}
	fetching, offered, pulling := ui.NewSignal(false), ui.NewSignal(false), ui.NewSignal(false)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(v.Name).Style(title)
		ui.Text(v.ClusterName+", seen from "+at.Node).Style(muted, push)
		ui.SearchField(search).Label("Search the storage").Style(s.Width(180))
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		if holds(client.Discs, client.Templates, client.Importable) {
			ui.Button("Send a file").OnClick(func() {
				var f *File
				a.work(func(context.Context) (err error) { f, err = a.host.PickFile(); return err }, func(err error) {
					if err != nil {
						a.notify("The file cannot be read: " + err.Error())
					}
					if f == nil {
						return
					}
					what := fileKind(f.Name)
					if !holds(what) {
						_ = f.Body.Close()
						a.notify("This storage does not take " + holdsWord(what) + ".")
						return
					}
					a.send(f, at, what, func(string) { a.notify("“" + f.Name + "” is there"); l.again() })
				})
			})
			ui.Button("Download from an address").OnClick(func() { fetching.Set(true) })
		}
		if holds(client.Templates) {
			ui.Button("Get a template").OnClick(func() { offered.Set(true) })
			ui.Button("Get an image of a registry").OnClick(func() { pulling.Set(true) })
		}
		ui.Button("Delete").Disabled(func() bool { f := current.Get(); return f == nil || bool(f.Protected) }).OnClick(func() {
			f := *current.Peek()
			lost := map[string]string{
				"backup": "This backup is lost" + aboutGuest(f) + ".", client.Discs: "Guests with this disc in their drive may no longer start.", client.Templates: "Containers made from it stay.",
			}[f.Kind]
			if f.Kind == client.Disks || f.Kind == client.Roots {
				lost = "The data on this disk is lost. ProxCenter looks first whether the guest " + string(f.VMID) + " is still there, and then refuses."
			}
			gone.Set(&loss{name: f.File(), what: "Delete “" + f.File() + "”?", lost: cmp.Or(lost, "The file is lost."), label: "Delete it", do: func() {
				a.change("“"+f.File()+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteVolume(ctx, at, f) }, l.again)
			}})
		})
	})
	if len(kinds) > 2 {
		labels := make([]string, len(kinds))
		for i, k := range kinds {
			labels[i] = k.Name
		}
		ui.Row().Style(s.Padding(0, 12)).Children(func() { ui.Segmented(kind, labels...) })
	}
	l.shows("Nothing is on this storage.")
	ui.Table(list, id, []ui.TableColumn{{Title: "Name", MinWidth: 280}, {Title: "Kind", Width: 130}, {Title: "Guest", Width: 70}, {Title: "Size", Width: 100, Align: s.End}, {Title: "Made", Width: 140}, {Title: "Notes", MinWidth: 140}}, func(f client.Volume, col int) {
		notes, kind := f.Notes, f.Kind
		if k := pick(volumeKinds, func(k client.Named) string { return k.ID }, f.Kind); k != nil {
			kind = strings.ToLower(k.Name)
		}
		if f.Protected {
			notes = strings.TrimSuffix("protected, "+notes, ", ")
		}
		ui.Text([...]string{f.File(), kind, string(f.VMID), size(f.Size), when(f.Made), notes}[col]).Style(single)
	}).Select(chosen).RowLabel(client.Volume.File).Label("Contents").Style(s.Grow(1))
	ui.Dialog(fetching, func(panel ui.Element) {
		a.fetch(panel, v.Content, func() { fetching.Set(false) }, func(kind, name, address, sum string, verify bool) {
			follow("Download “"+name+"”", func(ctx context.Context, c *client.Client) (string, error) {
				return c.FetchFile(ctx, at, kind, name, address, sum, verify)
			}, func() { fetching.Set(false) })
		})
	})
	ui.Dialog(offered, func(panel ui.Element) {
		a.appliances(panel, at, func() { offered.Set(false) }, func(file string) {
			follow("Download “"+file+"”", func(ctx context.Context, c *client.Client) (string, error) { return c.FetchAppliance(ctx, at, file) }, func() { offered.Set(false) })
		})
	})
	ui.Dialog(pulling, func(panel ui.Element) {
		a.registryImage(panel, at, func() { pulling.Set(false) }, func(image string) {
			follow("Get “"+image+"”", func(ctx context.Context, c *client.Client) (string, error) { return c.PullImage(ctx, at, image) }, func() { pulling.Set(false) })
		})
	})
}

func holdsWord(kind string) string { return cmp.Or(holds[kind], kind) }

func aboutGuest(f client.Volume) string {
	if f.VMID == "" {
		return ""
	}
	return ", of the guest " + string(f.VMID)
}

// fileKind tells by its name what a file is for.
func fileKind(name string) string {
	name = strings.ToLower(name)
	for _, end := range []string{".tar.gz", ".tar.xz", ".tar.zst", ".tar"} {
		if strings.HasSuffix(name, end) {
			return client.Templates
		}
	}
	if strings.HasSuffix(name, ".iso") {
		return client.Discs
	}
	return client.Importable
}

// fetch is the form for a file that a node downloads.
func (a *App) fetch(panel ui.Element, content []string, shut func(), get func(kind, name, address, sum string, verify bool)) {
	panel.Label("Download from an address").Style(s.Width(520))
	address, name, sum, verify := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(true)
	usual := func() string {
		file, _, _ := strings.Cut(strings.TrimSpace(address.Get()), "?")
		if _, after, ok := strings.Cut(file, "://"); ok && strings.Contains(after, "/") {
			return path.Base(file)
		}
		return ""
	}
	called := func() string { return cmp.Or(strings.TrimSpace(name.Get()), usual()) }
	ui.Text("Download from an address").Style(title)
	ui.Text("The node downloads it, not this computer.").Style(muted)
	ui.Field("Address", func() { ui.TextInput(address).Placeholder("https://example.com/debian-13.iso").Focus() })
	ui.Field("Name on the storage", func() { ui.TextInput(name) }).Description(func() string {
		if n := usual(); n != "" {
			return "Empty means " + n
		}
		return "Its end tells what it is, such as .iso or .tar.zst."
	})
	ui.Field("Checksum", func() { ui.TextInput(sum) }).Description("SHA-256, SHA-384 or SHA-512. The node then checks what it got.")
	ui.Checkbox(verify, "Check the certificate of this address")
	problem := func() string {
		if n := called(); n != "" && !slices.Contains(content, fileKind(n)) {
			return "This storage does not take " + holdsWord(fileKind(n)) + "."
		}
		return ""
	}
	ui.Text(problem).Style(warning)
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(shut)
		ui.PrimaryButton("Download").Disabled(func() bool { return called() == "" || strings.TrimSpace(address.Get()) == "" || problem() != "" }).OnClick(func() {
			n := ui.Untrack(called)
			get(fileKind(n), n, strings.TrimSpace(address.Peek()), strings.TrimSpace(sum.Peek()), verify.Peek())
		})
	})
}

func (a *App) appliances(panel ui.Element, at client.Shelf, shut func(), get func(file string)) {
	panel.Label("Templates").Style(s.Width(760), s.MaxWidth(760), s.Height(560))
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Appliance, error) {
		return c.Appliances(ctx, at.Cluster, at.Node)
	})
	search, chosen := ui.NewSignal(""), ui.NewSignal("")
	list := ui.NewMemoFunc(func() (out []client.Appliance) {
		for _, v := range l.list.Get() {
			if has(search.Get(), v.Name, v.Title, v.Section) {
				out = append(out, v)
			}
		}
		return out
	}, nil)
	ui.Row().Style(s.Gap(8), s.Align(s.Center), wide).Children(func() {
		ui.Text("Templates of Proxmox").Style(title, push)
		ui.SearchField(search).Label("Search templates").Style(s.Width(200))
	})
	l.shows("Proxmox offers none. The node may need to reach the internet.")
	ui.Table(list, func(v client.Appliance) string { return v.File }, []ui.TableColumn{{Title: "Template", MinWidth: 180}, {Title: "Version", Width: 100}, {Title: "Kind", Width: 100}, {Title: "What it is", MinWidth: 240}}, func(v client.Appliance, col int) {
		ui.Text([...]string{v.Name, v.Version, v.Section, v.Title}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v client.Appliance) string { return v.Name }).Label("Templates of Proxmox").Style(s.Grow(1), wide)
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(shut)
		ui.PrimaryButton("Download").Disabled(func() bool { return chosen.Get() == "" }).OnClick(func() { get(chosen.Peek()) })
	})
}

func (a *App) registryImage(panel ui.Element, at client.Shelf, shut func(), get func(image string)) {
	panel.Label("Get an image of a registry").Style(s.Width(460))
	image, tag, tags := ui.NewSignal(""), ui.NewSignal("latest"), ui.NewSignalFunc([]string(nil), slices.Equal[[]string])
	ui.Text("Get an image of a registry").Style(title)
	ui.Text("Proxmox makes a template of a container from it. This needs Proxmox VE 9.1.").Style(muted)
	ui.Field("Image", func() { ui.TextInput(image).Placeholder("nginx, or registry.example.com/team/app").Focus() })
	ui.Row().Style(s.Gap(8), s.Align(s.End), wide).Children(func() {
		ui.Box().Style(push).Children(func() {
			ui.DynamicOn(func() bool { return len(tags.Get()) > 0 }, func(known bool) {
				if known {
					choice("Version", tag, func() []client.Named { return strung(tags.Get()) })()
				} else {
					entry("Version", tag)()
				}
			})
		})
		ui.Button("Look for versions").Disabled(func() bool { return strings.TrimSpace(image.Get()) == "" }).OnClick(func() {
			on, what := a.client, strings.TrimSpace(image.Peek())
			var found []string
			a.work(func(ctx context.Context) (err error) { found, err = on.ImageTags(ctx, at, what); return err }, func(err error) {
				if err != nil {
					a.notify(err.Error())
					return
				}
				tags.Set(found)
				if !slices.Contains(found, tag.Peek()) {
					tag.Set(first(found))
				}
			})
		})
	})
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(shut)
		ui.PrimaryButton("Get it").Disabled(func() bool { return strings.TrimSpace(image.Get()) == "" || strings.TrimSpace(tag.Get()) == "" }).OnClick(func() {
			get(strings.TrimSpace(image.Peek()) + ":" + strings.TrimSpace(tag.Peek()))
		})
	})
}

// devices lists the names a cluster has for devices that guests can use.
func (a *App) devices() {
	type row struct {
		client.Mapping
		cluster string
	}
	all := ui.Untrack(a.clusters)
	l := load(a, 0, func(ctx context.Context, c *client.Client) (out []row, err error) {
		for _, k := range all {
			found, err := c.Mappings(ctx, k.ID)
			if err != nil {
				return out, fmt.Errorf("%s: %w", k.Name, err)
			}
			for _, m := range found {
				out = append(out, row{m, k.Name})
			}
		}
		return out, nil
	})
	ui.Row().Style(bar).Children(func() {
		ui.Text("Names for PCI and USB devices, so that a guest finds one on every node. They are made in Proxmox, or when a graphics card is given to a guest.").Style(muted, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No devices have names.")
	ui.Table(l.list, func(m row) string { return m.cluster + m.Kind + m.ID }, []ui.TableColumn{{Title: "Name", MinWidth: 140}, {Title: "Kind", Width: 60}, {Title: "Cluster", Width: 120}, {Title: "Where", MinWidth: 280}, {Title: "Comment", MinWidth: 160}}, func(m row, col int) {
		var on []string
		for _, d := range m.Devices {
			node, place := "", ""
			for part := range strings.SplitSeq(d, ",") {
				switch k, v, _ := strings.Cut(part, "="); k {
				case "node":
					node = v
				case "path":
					place = v
				case "id":
					place = cmp.Or(place, v)
				}
			}
			on = append(on, node+": "+place)
		}
		ui.Text([...]string{m.ID, strings.ToUpper(m.Kind), m.cluster, strings.Join(on, ", "), m.Comment}[col]).Style(single)
	}).RowLabel(func(m row) string { return m.ID }).Label("Devices").Style(s.Grow(1))
}

// storageField is a setting of a type of storage.
type storageField struct {
	key, label string
	flag       bool
	secret     bool
	fixed      bool // it cannot be changed later
	long       bool
	options    []string
	hint       string
}

type storageKind struct {
	name     string
	fields   []storageField
	contents []string
	shared   bool   // the user says whether all nodes see the same data
	scan     string // the field a scan fills
}

var (
	anyFile      = []string{client.Disks, client.Roots, client.Templates, client.Discs, "backup", "snippets", client.Importable}
	storageKinds = map[string]storageKind{
		"nfs": {name: "NFS", contents: anyFile, scan: "export", fields: []storageField{{key: "server", label: "Address of the server", fixed: true}, {key: "export", label: "Export", fixed: true}, {key: "options", label: "Options for the mount", hint: "vers=4.2"}}},
		"cifs": {name: "SMB (Windows share)", contents: anyFile, scan: "share", fields: []storageField{{key: "server", label: "Address of the server", fixed: true}, {key: "username", label: "User"}, {key: "password", label: "Password", secret: true}, {key: "domain", label: "Domain"},
			{key: "share", label: "Share", fixed: true}, {key: "subdir", label: "Folder in it", hint: "/backups"}, {key: "smbversion", label: "Version of SMB", options: []string{"default", "2.0", "2.1", "3", "3.0", "3.11"}}}},
		"iscsi":  {name: "iSCSI", contents: []string{client.Disks, "none"}, scan: "target", fields: []storageField{{key: "portal", label: "Address of the target", fixed: true, hint: "10.0.0.10:3260"}, {key: "target", label: "Target", fixed: true, hint: "iqn.…"}, {key: "managed-multipath", label: "Proxmox handles several paths", flag: true}}},
		"lvm":    {name: "LVM", contents: []string{client.Disks, client.Roots}, shared: true, scan: "vgname", fields: []storageField{{key: "vgname", label: "Volume group", fixed: true}, {key: "base", label: "Made on the volume of an iSCSI storage", fixed: true, hint: "san:0.0.0.scsi-…"}, {key: "saferemove", label: "Overwrite the data of a disk that is deleted", flag: true}}},
		"rbd":    {name: "Ceph of another cluster, for disks", contents: []string{client.Disks, client.Roots}, fields: []storageField{{key: "monhost", label: "Its monitors", hint: "10.0.0.1 10.0.0.2 10.0.0.3"}, {key: "pool", label: "Pool"}, {key: "username", label: "User", hint: "admin"}, {key: "keyring", label: "Key of the user", secret: true, long: true}, {key: "krbd", label: "Through the kernel", flag: true}}},
		"cephfs": {name: "Ceph of another cluster, for files", contents: []string{client.Templates, client.Discs, "backup", "snippets", client.Importable}, fields: []storageField{{key: "monhost", label: "Its monitors", hint: "10.0.0.1 10.0.0.2 10.0.0.3"}, {key: "username", label: "User", hint: "admin"}, {key: "keyring", label: "Key of the user", secret: true, long: true}, {key: "fs-name", label: "Filesystem", hint: "the usual one"}}},
		"zfs": {name: "ZFS over iSCSI", contents: []string{client.Disks}, fields: []storageField{{key: "portal", label: "Address of the target", fixed: true}, {key: "pool", label: "Pool", fixed: true}, {key: "target", label: "Target", fixed: true}, {key: "iscsiprovider", label: "Program on the target", fixed: true, options: []string{"LIO", "comstar", "istgt", "iet"}},
			{key: "lio_tpg", label: "Portal group, for LIO", hint: "tpg1"}, {key: "blocksize", label: "Size of a block", fixed: true, hint: "8k"}, {key: "sparse", label: "Take room only when it is written", flag: true}, {key: "nowritecache", label: "No cache for writing", flag: true}}},
		"dir": {name: "Folder of the nodes", contents: anyFile, shared: true, fields: []storageField{{key: "path", label: "Folder", fixed: true, hint: "/mnt/data"}, {key: "is_mountpoint", label: "Something must be mounted there", flag: true}}},
	}
	storageOrder = []string{"nfs", "cifs", "iscsi", "lvm", "rbd", "cephfs", "zfs", "dir", "pbs"}
	limitWords   = []client.Named{{ID: "default", Name: "Usually"}, {ID: "migration", Name: "Moves of guests"}, {ID: "restore", Name: "Restores"}, {ID: "clone", Name: "Clones"}, {ID: "move", Name: "Moves of disks"}}
)

// storageForm is what the form for a storage starts with. One with a name in
// its plan is there already.
type storageForm struct {
	cluster, kind string
	plan          client.StoragePlan
	was           map[string]client.Loose
}

func formOf(v client.Storage, now map[string]client.Loose) storageForm {
	split := func(key string) []string {
		return slices.DeleteFunc(strings.Split(string(now[key]), ","), func(p string) bool { return p == "" })
	}
	f := storageForm{cluster: v.Cluster, kind: v.Type, was: now, plan: client.StoragePlan{Name: v.Name, Content: split("content"), Nodes: split("nodes"), Enabled: now["disable"] != "1", Limits: map[string]float64{}}}
	for _, limit := range split("bwlimit") {
		k, n, _ := strings.Cut(limit, "=")
		if kib, err := strconv.ParseFloat(n, 64); err == nil {
			f.plan.Limits[k] = kib / 1024
		}
	}
	return f
}

func (a *App) storageForm(f storageForm, back func()) {
	there := f.plan.Name != ""
	cluster, kind, name := ui.NewSignal(f.cluster), ui.NewSignal(f.kind), ui.NewSignal(f.plan.Name)
	texts, flags := map[string]*ui.Signal[string]{}, map[string]*ui.Signal[bool]{}
	for _, k := range storageKinds { // a value stays when another type is chosen
		for _, field := range k.fields {
			texts[field.key], flags[field.key] = ui.NewSignal(string(f.was[field.key])), ui.NewSignal(f.was[field.key] == "1")
			if len(field.options) > 0 && texts[field.key].Peek() == "" {
				texts[field.key].Set(field.options[0])
			}
		}
	}
	content, nodes := ui.NewSignalFunc(f.plan.Content, slices.Equal[[]string]), ui.NewSignalFunc(f.plan.Nodes, slices.Equal[[]string])
	enabled, shared, everywhere, more := ui.NewSignal(f.plan.Enabled), ui.NewSignal(f.was["shared"] == "1"), ui.NewSignal(len(f.plan.Nodes) == 0), ui.NewSignal(len(f.plan.Limits) > 0)
	limits := map[string]*ui.Signal[string]{}
	for _, w := range limitWords {
		limits[w.ID] = ui.NewSignal("")
		if n := f.plan.Limits[w.ID]; n > 0 {
			limits[w.ID].Set(plainNumber(n))
		}
	}
	server, datastore, namespace := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
	on := func() (names []string) {
		if inv := a.inventory.Get(); inv != nil {
			if k := pick(inv.Clusters, func(k client.Cluster) string { return k.ID }, cluster.Get()); k != nil {
				for _, n := range k.Nodes {
					names = append(names, n.Name)
				}
			}
		}
		return names
	}
	fields := func(k storageKind) map[string]any {
		out := map[string]any{}
		for _, field := range k.fields {
			if field.flag {
				out[field.key] = flags[field.key].Peek()
			} else {
				out[field.key] = strings.TrimSpace(texts[field.key].Peek())
			}
		}
		return out
	}
	save := func() {
		where, called := cluster.Peek(), strings.TrimSpace(name.Peek())
		var to []string
		if !everywhere.Peek() {
			if to = nodes.Peek(); len(to) == 0 {
				a.notify("Choose at least one node, or all of them.")
				return
			}
		}
		if kind.Peek() == "pbs" {
			from, store, space := server.Peek(), datastore.Peek(), strings.TrimSpace(namespace.Peek())
			a.change("“"+called+"” is added", func(ctx context.Context, c *client.Client) error {
				return c.AttachServer(ctx, where, called, from, store, space, to)
			}, back)
			return
		}
		k := storageKinds[kind.Peek()]
		next := client.StoragePlan{Name: called, Type: kind.Peek(), Fields: fields(k), Nodes: to, Enabled: enabled.Peek(), Limits: map[string]float64{}}
		for _, c := range content.Peek() {
			if slices.Contains(k.contents, c) {
				next.Content = append(next.Content, c)
			}
		}
		if k.shared {
			next.Shared = new(shared.Peek())
		}
		for id, text := range limits {
			if v := strings.TrimSpace(text.Peek()); v != "" {
				n, err := strconv.ParseFloat(v, 64)
				if err != nil || n <= 0 {
					a.notify("Limits must be numbers above 0, or empty.")
					return
				}
				next.Limits[id] = n
			}
		}
		if there {
			a.change("“"+called+"” is saved", func(ctx context.Context, c *client.Client) error { return c.ChangeStorage(ctx, where, next) }, back)
			return
		}
		c := a.client
		var off, unsure []string
		a.work(func(ctx context.Context) (err error) { off, unsure, err = c.AddStorage(ctx, where, next); return err }, func(err error) {
			if err != nil {
				a.notify(err.Error())
				return
			}
			switch {
			case len(off) > 0:
				a.notify("“" + called + "” is added, but does not work on " + strings.Join(off, ", ") + ". Check its settings")
			case len(unsure) > 0:
				a.notify("“" + called + "” is added. It is not known whether it works on " + strings.Join(unsure, ", "))
			default:
				a.notify("“" + called + "” is added and works")
			}
			back()
		})
	}
	what := "Add a storage"
	if there {
		what = "Change “" + f.plan.Name + "”"
	}
	sheet(what, back, save, func() {
		if !there {
			beside(choice("Cluster", cluster, a.clusters), choice("Type", kind, func() (out []client.Named) {
				for _, k := range storageOrder {
					out = append(out, client.Named{ID: k, Name: cmp.Or(storageKinds[k].name, "Backup Server")})
				}
				return out
			}))
			ui.Field("Name", func() { ui.TextInput(name).Focus() }).Description("Letters, digits, dash, dot and underscore. It cannot be changed later.")
		}
		ui.DynamicOn(func() [2]string { return [2]string{kind.Get(), cluster.Get()} }, func(key [2]string) {
			if key[0] == "pbs" {
				a.serverFields(server, datastore, namespace)
				return
			}
			k := storageKinds[key[0]]
			if !there {
				content.Set(slices.DeleteFunc([]string{client.Disks, client.Roots, client.Discs, client.Templates, "backup"}, func(c string) bool {
					return !slices.Contains(k.contents, c) || len(k.contents) == len(anyFile) && c != "backup" && c != client.Discs && c != client.Templates
				}))
			}
			for _, field := range k.fields {
				switch {
				case there && field.fixed:
					fact(field.label, cmp.Or(string(f.was[field.key]), "not set"))
				case field.flag:
					ui.Checkbox(flags[field.key], field.label)
				case len(field.options) > 0:
					choice(field.label, texts[field.key], func() []client.Named { return strung(field.options) })()
				case field.long:
					ui.Field(field.label, func() { ui.TextArea(texts[field.key]).Style(wide, s.Height(80)) }).Description(stays(there))
				default:
					ui.Field(field.label, func() { ui.TextInput(texts[field.key]).Password(field.secret).Placeholder(field.hint) }).Description(stays(there && field.secret))
				}
			}
			if k.scan != "" && !there {
				a.lookFor(key[1], key[0], on, func() map[string]any { return fields(k) }, texts[k.scan])
			}
			heading("What it holds")
			for _, c := range k.contents {
				ticked(content, c, upper(holds[c]))
			}
			if k.shared {
				ui.Checkbox(shared, "All nodes see the same data on it")
			}
			ui.Checkbox(enabled, "In use")
			ui.Collapsible("Limits of speed", more, func() {
				ui.Column().Style(s.Gap(12), wide).Children(func() {
					ui.Text("In MiB per second. Empty means the limit of the datacenter.").Style(muted)
					var all []func()
					for _, w := range limitWords {
						all = append(all, entry(w.Name, limits[w.ID]))
					}
					beside(all[:3]...)
					beside(all[3:]...)
				})
			})
		})
		heading("On which nodes")
		ui.Checkbox(everywhere, "All nodes, also later ones")
		ui.Dynamic(func() {
			if !everywhere.Get() {
				for _, n := range on() {
					ticked(nodes, n, n)
				}
			}
		})
	})
}

// stays says that an empty secret stays as it is.
func stays(there bool) string {
	if there {
		return "Empty means that it stays as it is."
	}
	return ""
}

// serverFields choose a place on a Backup Server.
func (a *App) serverFields(server, datastore, namespace *ui.Signal[string]) {
	servers := func() (out []client.Backups) {
		if inv := a.inventory.Get(); inv != nil {
			return inv.Backups
		}
		return nil
	}
	id := func(v client.Backups) string { return v.ID }
	beside(choice("Backup Server", server, func() (out []client.Named) {
		for _, v := range servers() {
			out = append(out, client.Named{ID: v.ID, Name: v.Name})
		}
		return out
	}), choice("Datastore", datastore, func() (out []client.Named) {
		if v := pick(servers(), id, server.Get()); v != nil {
			for _, d := range v.Datastores {
				out = append(out, client.Named{ID: d.Name, Name: d.Name})
			}
		}
		return out
	}), entry("Namespace", namespace))
	ui.Text("The server makes an account on the Backup Server that can only store and read backups of this place. A namespace that is missing is made.").Style(muted)
}

// lookFor lets a node look what a server offers, and puts the choice into into.
func (a *App) lookFor(cluster, kind string, nodes func() []string, fields func() map[string]any, into *ui.Signal[string]) {
	node := ui.NewSignal(first(ui.Untrack(nodes)))
	found, chosen, busy := ui.NewSignalFunc([]client.Offered(nil), nil), ui.NewSignal(""), ui.NewSignal(false)
	ui.Row().Style(s.Gap(8), s.Align(s.Center), wide).Children(func() {
		ui.Button("Look what is there").Disabled(func() bool { return busy.Get() || node.Get() == "" }).OnClick(func() {
			on, at, in := a.client, node.Peek(), fields()
			var all []client.Offered
			busy.Set(true)
			a.work(func(ctx context.Context) (err error) { all, err = on.LookFor(ctx, cluster, at, kind, in); return err }, func(err error) {
				busy.Set(false)
				switch {
				case err != nil:
					a.notify(err.Error())
				case len(all) == 0:
					a.notify("The node found nothing")
				default:
					found.Set(all)
				}
			})
		})
		ui.Text("from").Style(muted)
		ui.Select(node, nodes).Label("Node that looks").Style(s.Width(140))
	})
	ui.Watch(chosen.Get, func(v, _ string) { into.Set(v) })
	ui.Show(func() bool { return len(found.Get()) > 0 }, func() {
		choice("Found", chosen, func() (out []client.Named) {
			for _, v := range found.Get() {
				out = append(out, client.Named{ID: v.Value, Name: strings.TrimSuffix(v.Value+", "+v.Detail, ", ")})
			}
			return out
		})()
	})
}
