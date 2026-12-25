package app

import (
	"context"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// sheet is a form that is too long for a dialog and takes the whole page.
func sheet(name string, back, save func(), fields func()) {
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(name).Style(title, push, single)
		ui.PrimaryButton("Save").OnClick(save)
	})
	ui.ScrollView().Style(s.Grow(1)).Children(func() {
		ui.Column().Style(s.Padding(12), s.Gap(12), s.MaxWidth(720)).Children(fields)
	})
}

// sharing are the fields that say which customers may use something of the
// provider. For a customer there are none, and read returns no grants.
func (a *App) sharing(everyone bool, g *client.Grants) (view func(), read func() (bool, *client.Grants)) {
	if !ui.Untrack(a.ours) {
		return func() {}, func() (bool, *client.Grants) { return false, nil }
	}
	if g == nil {
		g = &client.Grants{}
	}
	who, given := ui.NewSignal(0), ui.NewSignalFunc(g.Tenants, slices.Equal[[]string])
	switch {
	case everyone:
		who.Set(1)
	case len(g.Tenants) > 0:
		who.Set(2)
	}
	view = func() {
		heading("Who may use it")
		ui.Segmented(who, "Only you", "Every customer", "Chosen customers")
		if len(g.VDCs) > 0 {
			ui.Text("It is also given to virtual datacenters: " + itoa(len(g.VDCs)) + ". That is set there.").Style(muted)
		}
		ui.DynamicOn(func() bool { return who.Get() == 2 }, func(chosen bool) {
			if !chosen {
				return
			}
			a.customers(given, func(client.Tenant) bool { return true })
		})
	}
	read = func() (bool, *client.Grants) {
		if who.Peek() == 2 {
			return false, &client.Grants{Tenants: given.Peek()}
		}
		return who.Peek() == 1, &client.Grants{}
	}
	return view, read
}

// customers are boxes for the customers that may be chosen.
func (a *App) customers(chosen *ui.Signal[[]string], may func(client.Tenant) bool) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Tenant, error) {
		all, err := c.Tenants(ctx)
		return slices.DeleteFunc(all, func(t client.Tenant) bool { return t.Kind == "" || !may(t) }), err
	})
	l.shows("There are no customers yet.")
	ui.For(l.list, func(t client.Tenant) string { return t.ID }, func(t client.Tenant) {
		ticked(chosen, t.ID, t.Name)
	})
}

// ticked is a box that puts something into a list or takes it out.
func ticked(list *ui.Signal[[]string], id, label string) {
	on := ui.NewSignal(slices.Contains(list.Peek(), id))
	ui.Checkbox(on, label).OnChange(func() {
		next := slices.DeleteFunc(slices.Clone(list.Peek()), func(v string) bool { return v == id })
		if on.Peek() {
			next = append(next, id)
		}
		list.Set(next)
	})
}

func (a *App) ownImages(edit func(*client.OwnImage)) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.OwnImage, error) { return c.OwnImages(ctx) })
	id := func(v client.OwnImage) string { return v.ID }
	chosen, q := ui.NewSignal(""), questions()
	current := ui.NewMemoFunc(func() *client.OwnImage { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	change := func(v client.OwnImage) { edit(&v) }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Add an image").OnClick(func() {
			edit(&client.OwnImage{Source: client.FromAddress, Vendor: "custom", Arch: "amd64", Format: "qcow2", Disk: "20G", LeastMemory: 512, Memory: 2048, LeastCores: 1, Cores: 2, OSType: "l26"})
		})
		ui.Button("Change").Disabled(none).OnClick(func() { change(*current.Peek()) })
		ui.Button("Delete").Disabled(none).OnClick(func() {
			v := *current.Peek()
			q.ask("Delete the image “"+v.Name+"”?", "Blueprints that use it no longer work. Guests made from it stay, and so does its file on a storage.", func() {
				a.change("“"+v.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteImage(ctx, v.ID) }, l.again)
			})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No images of your own. An image is a disk with a ready system, or a disc to install one from.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Image", MinWidth: 160}, {Title: "Version", Width: 90}, {Title: "Format", Width: 70}, {Title: "Comes from", MinWidth: 260}, {Title: "Used by", Width: 170}}, func(v client.OwnImage, col int) {
		from, by := v.Address, "you"
		if v.Source == client.FromVolume {
			from = v.Volume + " on " + v.Node
			if len(v.Copies) > 0 {
				from += ", and copies: " + itoa(len(v.Copies))
			}
		}
		ui.Text([...]string{v.Name, v.Version, v.Format, from, by + usedBy(v.Shared, v.Grants)}[col]).Style(single)
	}).Select(chosen).OnActivate(change).RowLabel(func(v client.OwnImage) string { return v.Name }).Label("Your own images").Style(s.Grow(1))
}

func usedBy(everyone bool, g *client.Grants) string {
	switch {
	case everyone:
		return " and every customer"
	case g != nil && len(g.Tenants)+len(g.VDCs) > 0:
		return " and chosen customers"
	}
	return ""
}

// shelf are the fields that choose a storage on a node that holds one kind of
// content.
func (a *App) shelf(kind func() string, chosen *ui.Signal[client.Shelf]) {
	places, labels := a.nodesUp()
	at, on := chosen.Peek(), ui.NewSignal("")
	for _, l := range labels {
		if places[l] == [2]string{at.Cluster, at.Node} {
			on.Set(l)
		}
	}
	if at.Node != "" && on.Peek() == "" { // it is down now
		away := at.Node + " (" + ui.Untrack(func() string { return a.clusterName(at.Cluster) }) + "), which is down"
		places[away], labels = [2]string{at.Cluster, at.Node}, append(labels, away)
		on.Set(away)
	}
	if on.Peek() == "" {
		on.Set(first(labels))
	}
	all := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Storage, error) {
		all, _, err := c.Storages(ctx)
		return all, err
	})
	fit := func() (out []string) {
		place := places[on.Get()]
		for _, v := range all.list.Get() {
			if v.On(place[0], place[1]) && slices.Contains(v.Content, kind()) && !slices.Contains(out, v.Name) {
				out = append(out, v.Name)
			}
		}
		return out
	}
	storage := ui.NewSignal(at.Storage)
	ui.WatchFunc(fit, func(names, _ []string) {
		if !slices.Contains(names, storage.Peek()) {
			storage.Set(first(names))
		}
	}, slices.Equal[[]string])
	ui.Watch(func() client.Shelf {
		place := places[on.Get()]
		return client.Shelf{Cluster: place[0], Node: place[1], Storage: storage.Get()}
	}, func(v, _ client.Shelf) { chosen.Set(v) })
	all.failed()
	beside(func() { ui.Field("Node", func() { ui.Select(on, labels).Style(wide) }) }, func() { ui.Field("Storage", func() { ui.Select(storage, fit).Style(wide) }) })
	ui.Show(func() bool { return !all.first.Get() && len(fit()) == 0 }, func() {
		ui.Text(func() string {
			return "No storage of this node takes " + holds[kind()] + ". Allow it in the settings of a storage."
		}).Style(warning)
	})
}

// holds says in words what a storage holds.
var holds = map[string]string{client.Disks: "disks of machines", client.Roots: "disks of containers", client.Discs: "discs", client.Templates: "templates of containers", client.Importable: "disks to make guests from", "backup": "backups", "snippets": "snippets", "none": "nothing itself"}

// volumes are the fields that choose a file on a storage.
func (a *App) volumes(label string, v *ui.Signal[client.Copy]) {
	kinds, kind := []string{client.Importable, client.Disks, client.Discs}, ui.NewSignal(0)
	name := v.Peek().Volume
	storage, _, _ := strings.Cut(name, ":")
	switch {
	case strings.Contains(name, ":iso/"):
		kind.Set(2)
	case name != "" && !strings.Contains(name, ":import/"):
		kind.Set(1)
	}
	now := func() string { return kinds[kind.Get()] }
	at := ui.NewSignal(client.Shelf{Cluster: v.Peek().Cluster, Node: v.Peek().Node, Storage: storage})
	ui.Text(label).Style(muted)
	ui.Segmented(kind, "Disks to import", "Disks of guests", "Discs")
	a.shelf(now, at)
	ui.DynamicOn(func() [2]any { return [2]any{at.Get(), now()} }, func(key [2]any) {
		place := key[0].(client.Shelf)
		if place.Storage == "" {
			return
		}
		files := load(a, 0, func(ctx context.Context, c *client.Client) ([]string, error) {
			return c.Volumes(ctx, place.Cluster, place.Node, place.Storage, key[1].(string))
		})
		if was := v.Peek(); was.Cluster != place.Cluster || was.Node != place.Node || !strings.HasPrefix(was.Volume, place.Storage+":") {
			v.Set(client.Copy{})
		}
		file := ui.NewSignal(v.Peek().Volume)
		ui.Watch(file.Get, func(name, _ string) { v.Set(client.Copy{Cluster: place.Cluster, Node: place.Node, Volume: name}) })
		choice("File", file, func() []client.Named { return strung(files.list.Get()) })()
		files.shows("This storage has none.")
	})
}

// addingImage is the form for an own image. One without an id is new.
func (a *App) addingImage(v client.OwnImage, back func()) {
	name, vendor, version, tags := ui.NewSignal(v.Name), ui.NewSignal(v.Vendor), ui.NewSignal(v.Version), ui.NewSignal(v.Tags)
	source := ui.NewSignal(0)
	if v.Source == client.FromVolume {
		source.Set(2)
	}
	address, sums, insecure := ui.NewSignal(v.Address), ui.NewSignal(v.Sums), ui.NewSignal(v.Insecure)
	formats, arches := []string{"qcow2", "raw", "vmdk", "img", "iso"}, []string{"amd64", "x86_64", "arm64", "aarch64"}
	format, arch, system := ui.NewSignal(v.Format), ui.NewSignal(v.Arch), ui.NewSignal(v.OSType)
	disk, memory, cores, leastMemory, leastCores := ui.NewSignal(strings.TrimSuffix(v.Disk, "G")), ui.NewSignal(itoa(v.Memory)), ui.NewSignal(itoa(v.Cores)), ui.NewSignal(itoa(v.LeastMemory)), ui.NewSignal(itoa(v.LeastCores))
	file, to := ui.NewSignal[*File](nil), ui.NewSignal(client.Shelf{})
	volume, copies := ui.NewSignal(client.Copy{Cluster: v.Cluster, Node: v.Node, Volume: v.Volume}), ui.NewSignalFunc(v.Copies, slices.Equal[[]client.Copy])
	adding, another := ui.NewSignal(false), ui.NewSignal(client.Copy{})
	share, shared := a.sharing(v.Shared, v.Grants)
	ui.OnCleanup(func() { // unless it is on its way
		if f := file.Peek(); f != nil {
			_ = f.Body.Close()
		}
	})
	kind := func() string {
		if f := file.Get(); f != nil && diskKind(f) == "iso" {
			return client.Discs
		}
		return client.Importable
	}
	save := func() {
		next, size := v, 0
		next.Name, next.Vendor, next.Version, next.Tags = strings.TrimSpace(name.Peek()), strings.TrimSpace(vendor.Peek()), strings.TrimSpace(version.Peek()), strings.TrimSpace(tags.Peek())
		next.Arch, next.Format, next.OSType = arch.Peek(), format.Peek(), system.Peek()
		for _, n := range []struct {
			text  *ui.Signal[string]
			to    *int
			least int
		}{{disk, &size, 1}, {memory, &next.Memory, 128}, {cores, &next.Cores, 1}, {leastMemory, &next.LeastMemory, 128}, {leastCores, &next.LeastCores, 1}} {
			got, err := strconv.Atoi(strings.TrimSpace(n.text.Peek()))
			if err != nil || got < n.least {
				a.notify("Processors, memory and disk must be whole numbers.")
				return
			}
			*n.to = got
		}
		next.Disk = itoa(size) + "G"
		next.Shared, next.Grants = shared()
		next.Source, next.Address, next.Sums, next.Insecure = client.FromVolume, "", "", false
		if next.Name == "" {
			a.notify("Give the image a name.")
			return
		}
		store := func() {
			a.change("The image “"+next.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveImage(ctx, next) }, back)
		}
		switch source.Peek() {
		case 0:
			next.Source, next.Address, next.Sums, next.Insecure = client.FromAddress, strings.TrimSpace(address.Peek()), strings.TrimSpace(sums.Peek()), insecure.Peek()
			if next.Address == "" {
				a.notify("Fill in the address of the image.")
				return
			}
			store()
		case 1:
			f, shelf, what := file.Peek(), to.Peek(), ui.Untrack(kind)
			if f == nil || shelf.Storage == "" {
				a.notify("Choose a file and a storage.")
				return
			}
			next.Format, next.Cluster, next.Node, next.Copies = diskKind(f), shelf.Cluster, shelf.Node, nil
			file.Set(nil) // it closes when it is there
			back()
			a.send(f, shelf, what, func(stored string) {
				next.Volume = stored
				a.change("The image “"+next.Name+"” is ready to use", func(ctx context.Context, c *client.Client) error { return c.SaveImage(ctx, next) }, nil)
			})
		default:
			at := volume.Peek()
			if at.Volume == "" {
				a.notify("Choose the file of the image.")
				return
			}
			next.Cluster, next.Node, next.Volume, next.Copies = at.Cluster, at.Node, at.Volume, copies.Peek()
			store()
		}
	}
	heading_ := "Add an image"
	if v.ID != "" {
		heading_ = "Change “" + v.Name + "”"
	}
	sheet(heading_, back, save, func() {
		beside(func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) }, entry("Version", version), entry("Maker", vendor))
		ui.Segmented(source, "From an address", "From a file of yours", "On a storage already")
		ui.DynamicOn(source.Get, func(which int) {
			switch which {
			case 0:
				ui.Field("Address", func() { ui.TextInput(address).Placeholder("https://example.com/images/house.qcow2") }).Description("The node downloads it as a guest is made from it.")
				ui.Field("Address of its checksums", func() { ui.TextInput(sums).Placeholder("https://example.com/images/SHA256SUMS") })
				ui.Checkbox(insecure, "Do not check the certificate of this address")
			case 1:
				ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
					ui.Button("Choose a file").OnClick(func() {
						var f *File
						a.work(func(context.Context) (err error) { f, err = a.host.PickFile(); return err }, func(err error) {
							if err != nil {
								a.notify("The file cannot be read: " + err.Error())
							}
							if f == nil {
								return
							}
							if old := file.Peek(); old != nil {
								_ = old.Body.Close()
							}
							file.Set(f)
							if name.Peek() == "" {
								name.Set(strings.TrimSuffix(f.Name, filepath.Ext(f.Name)))
							}
						})
					})
					ui.Text(func() string {
						if f := file.Get(); f != nil {
							return f.Name + ", " + size(float64(f.Size))
						}
						return "A disk as qcow2, raw, vmdk or img, or a disc as iso."
					}).Style(muted)
				})
				a.shelf(kind, to)
			default:
				a.volumes("Where the image is", volume)
				entries(copies, "No copies. With a copy on another cluster, the image can be used there too.", func(v client.Copy) string { return v.Volume + " on " + v.Node + " of " + a.clusterName(v.Cluster) })
				ui.Row().Children(func() {
					ui.Button("Add a copy on another cluster").OnClick(func() { another.Set(client.Copy{}); adding.Set(true) })
				})
			}
		})
		heading("What is in it")
		ui.DynamicOn(func() bool { return source.Get() == 1 }, func(file bool) {
			fields := []func(){choice("System", system, func() []client.Named { return systems }), choice("Processor", arch, func() []client.Named { return strung(arches) })}
			if !file { // a file shows it
				fields = append(fields, choice("Format", format, func() []client.Named { return strung(formats) }))
			}
			beside(fields...)
		})
		heading("What a guest from it gets")
		beside(entry("Processors", cores), entry("Memory in MB", memory), entry("Disk in GB", disk))
		beside(entry("At least processors", leastCores), entry("At least memory in MB", leastMemory), entry("Tags", tags))
		share()
	})
	ui.Dialog(adding, func(panel ui.Element) {
		panel.Label("Add a copy").Style(s.Width(520))
		ui.Text("Add a copy on another cluster").Style(title)
		a.volumes("The same image, on a cluster that has none yet", another)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { adding.Set(false) })
			ui.PrimaryButton("Add").Disabled(func() bool { return another.Get().Volume == "" }).OnClick(func() {
				copies.Set(append(slices.Clone(copies.Peek()), another.Peek()))
				adding.Set(false)
			})
		})
	})
}

func (a *App) blueprints(use func(*making), edit func(*client.Blueprint)) {
	type both struct {
		all    []client.Blueprint
		images []client.Image
	}
	l := just(a, 0, func(ctx context.Context, c *client.Client) (v both, err error) {
		if v.all, err = c.Blueprints(ctx); err == nil {
			v.images, err = c.Images(ctx)
		}
		return v, err
	})
	id := func(v client.Blueprint) string { return v.ID }
	image := func(id string) client.Image {
		if v := pick(ui.Untrack(l.now).images, func(v client.Image) string { return v.ID }, id); v != nil {
			return *v
		}
		return client.Image{ID: id, Name: id}
	}
	list := ui.NewMemoFunc(func() []client.Blueprint { return l.now().all }, nil)
	chosen, q := ui.NewSignal(""), questions()
	current := ui.NewMemoFunc(func() *client.Blueprint { return pick(list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	foreign := func() bool { v := current.Get(); return v == nil || !v.Own }
	make := func(v client.Blueprint) {
		use(&making{name: v.Name, image: image(v.Image), Order: client.Order{Image: v.Image, Blueprint: v.ID, Hardware: v.Hardware, First: v.First, Start: true}})
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Make guests").Disabled(none).OnClick(func() { make(*current.Peek()) })
		ui.Button("New blueprint").OnClick(func() {
			edit(&client.Blueprint{Own: true, Public: true, Hardware: from(client.Image{Cores: 2, Memory: 2048}).Hardware})
		})
		ui.Button("Change").Disabled(foreign).OnClick(func() { v := *current.Peek(); edit(&v) })
		ui.Button("Copy").Disabled(none).OnClick(func() {
			v := *current.Peek()
			v.ID, v.Name, v.Own, v.Shared, v.Grants = "", v.Name+" copy", true, false, nil
			edit(&v)
		})
		ui.Button("Delete").Disabled(foreign).OnClick(func() {
			v := *current.Peek()
			q.ask("Delete the blueprint “"+v.Name+"”?", "Guests made from it stay.", func() {
				a.change("“"+v.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteBlueprint(ctx, v.ID) }, l.again)
			})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.failed()
	ui.Show(func() bool { return !l.first.Get() && l.problem.Get() == "" && len(list.Get()) == 0 }, func() {
		ui.Text("No blueprints. A blueprint is an image with everything a guest made from it gets.").Style(muted, s.Padding(8, 12))
	})
	ui.Table(list, id, []ui.TableColumn{{Title: "Blueprint", MinWidth: 150}, {Title: "Image", MinWidth: 150}, {Title: "Hardware", MinWidth: 210}, {Title: "Of", Width: 170}, {Title: "Description", MinWidth: 160}}, func(v client.Blueprint, col int) {
		of := "the provider"
		if v.Own {
			of = "you" + usedBy(v.Shared, v.Grants)
		}
		h := v.Hardware
		ui.Text([...]string{v.Name, image(v.Image).Name, itoa(h.Cores*max(h.Sockets, 1)) + " processors, " + size(float64(h.Memory)*(1<<20)) + ", " + strings.TrimSuffix(h.Disk, "G") + " GB", of, v.Description}[col]).Style(single)
	}).Select(chosen).OnActivate(make).RowLabel(func(v client.Blueprint) string { return v.Name }).Label("Blueprints").Style(s.Grow(1))
}

// drawing is the form for a blueprint. One without an id is new.
func (a *App) drawing(v client.Blueprint, back func()) {
	images := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Image, error) { return c.Images(ctx) })
	name, description, tags, image := ui.NewSignal(v.Name), ui.NewSignal(v.Description), ui.NewSignal(v.Tags), ui.NewSignal(v.Image)
	bridge, vlan := ui.NewSignal(v.Hardware.Bridge), ui.NewSignal(shownNumber(v.Hardware.VLAN))
	machine, moreMachine, readMachine := hardware(v.Hardware)
	system, moreSystem, readSystem := firstStart(v.First, false)
	share, shared := a.sharing(v.Shared, v.Grants)
	save := func() {
		next, problem := v, ""
		next.Name, next.Description, next.Tags, next.Image = strings.TrimSpace(name.Peek()), strings.TrimSpace(description.Peek()), strings.TrimSpace(tags.Peek()), image.Peek()
		next.Hardware = ui.Untrack(func() (h client.Hardware) { h, problem = readMachine(); return h })
		if problem == "" {
			next.First = ui.Untrack(func() (f client.FirstStart) { f, problem = readSystem(); return f })
		}
		tag, ok := whole(vlan.Peek())
		next.Hardware.Bridge, next.Hardware.VLAN = strings.TrimSpace(bridge.Peek()), tag
		next.Shared, next.Grants = shared()
		switch {
		case problem != "":
		case next.Name == "" || next.Image == "":
			problem = "Give the blueprint a name and an image."
		case !ok || tag != nil && (*tag < 1 || *tag > 4094):
			problem = "The VLAN must be a number up to 4094, or empty."
		}
		if problem != "" {
			a.notify(problem)
			return
		}
		a.change("The blueprint “"+next.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveBlueprint(ctx, next) }, back)
	}
	heading_ := "New blueprint"
	if v.ID != "" {
		heading_ = "Change “" + v.Name + "”"
	}
	sheet(heading_, back, save, func() {
		beside(func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) }, choice("Image", image, func() (out []client.Named) {
			for _, v := range images.list.Get() {
				out = append(out, client.Named{ID: v.ID, Name: strings.TrimSpace(v.Name)})
			}
			return out
		}))
		images.failed()
		beside(entry("Description", description), entry("Tags", tags))
		heading("Hardware")
		machine()
		beside(func() {
			ui.Field("Network", func() { ui.TextInput(bridge).Placeholder("vmbr0") }).Description("It is chosen again as a guest is made.")
		}, func() { ui.Field("VLAN", func() { ui.TextInput(vlan).Placeholder("none") }) })
		moreMachine()
		heading("First start")
		system()
		moreSystem()
		ui.Text("A password is never kept here. It is asked for as a guest is made.").Style(muted)
		share()
	})
}
