package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// This file is the provider's side of the databases of tenants, see docs/databases.md:
// the clusters that serve them, which virtual datacenter may have some, and all
// databases with their work. The password of a database is never here.

var databaseStates = map[string]string{
	"creating": "is being made", "restoring": "is being restored", "ready": "works", "changing": "is being changed", "degraded": "works, but an instance is missing", "down": "does not answer", "full": "its disk is full",
	"failed": "its work stopped", "deleting": "is being deleted", client.DatabaseKept: "deleted, its backups stay", client.DatabaseUnknown: "nobody knows", client.DatabaseLost: "is lost",
}

func (a *App) databasePlatforms() {
	a.guarded("Databases", true, []string{"admin.settings.view", "admin.settings.vdcs"}, func(client.Held) {
		opened := ui.NewSignal("")
		ui.DynamicOn(opened.Get, func(id string) {
			if id == "" {
				a.platformList(opened.Set)
				return
			}
			a.platform(id, func() { opened.Set("") })
		})
	})
}

// platformState says in some words whether a platform can serve databases.
func platformState(p client.DatabasePlatform) string {
	switch {
	case p.AddOn == nil:
		return "nothing is installed"
	case p.AddOn.Status == "installed":
		return "serves databases"
	case p.AddOn.Problem != "":
		return p.AddOn.Problem
	}
	return cmp.Or(map[string]string{"installing": "is being prepared", "failed": "its installation failed", "removing": "is being taken down"}[p.AddOn.Status], p.AddOn.Status)
}

func (a *App) platformList(open func(id string)) {
	l := load(a, readEvery, func(ctx context.Context, c *client.Client) ([]client.DatabasePlatform, error) {
		return c.DatabasePlatforms(ctx)
	})
	id := func(p client.DatabasePlatform) string { return p.ID }
	chosen, editing, run, gone := ui.NewSignal(""), ui.NewSignal[*client.DatabasePlatform](nil), ui.NewSignal(""), losses()
	current := ui.NewMemoFunc(func() *client.DatabasePlatform { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	with := func(f func(client.DatabasePlatform)) func() {
		return func() {
			if p := current.Peek(); p != nil {
				f(*p)
			}
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text("Databases").Style(title, push)
		ui.Button("New platform").OnClick(func() {
			editing.Set(&client.DatabasePlatform{Versions: []string{"17", "18"}, Instances: []int{1}, Days: 7, KeepDays: 14, Sizes: []client.DatabaseSize{{Name: "small", VCPUs: 1, MemoryMB: 2048}}})
		})
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Details").Disabled(none).OnClick(with(func(p client.DatabasePlatform) { open(p.ID) }))
		ui.Button("Change").Disabled(none).OnClick(with(func(p client.DatabasePlatform) { editing.Set(&p) }))
		ui.Button("Its installation").Disabled(func() bool { p := current.Get(); return p == nil || p.AddOn == nil || p.AddOn.Run == "" }).OnClick(with(func(p client.DatabasePlatform) { run.Set(p.AddOn.Run) }))
		ui.Button("Delete").Disabled(none).OnClick(with(func(p client.DatabasePlatform) {
			gone.Set(&loss{name: p.Name, what: "Delete the platform “" + p.Name + "”?", label: "Delete it", lost: "No datacenter can have databases there any more. What was installed in the cluster stays. It is refused while there are databases, or backups of deleted ones.", do: func() {
				var left []string
				a.change("“"+p.Name+"” is no platform any more", func(ctx context.Context, c *client.Client) (err error) {
					left, err = c.DeleteDatabasePlatform(ctx, p)
					return err
				}, func() { a.leftBehind(left); l.again() })
			}})
		}))
	})
	l.shows("No platforms. A platform is a Kubernetes cluster of yours that serves PostgreSQL databases to tenants, and nothing else.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 130}, {Title: "Cluster", MinWidth: 120}, {Title: "State", MinWidth: 180}, {Title: "Versions", Width: 110}, {Title: "Databases", Width: 90, Align: s.End}, {Title: "Deleted ones", Width: 110, Align: s.End}, {Title: "Bucket", MinWidth: 120}}, func(p client.DatabasePlatform, col int) {
		text := ui.Text([...]string{p.Name, p.ClusterName, platformState(p), strings.Join(p.Versions, ", "), itoa(p.Databases), itoa(p.Kept), p.TargetName}[col]).Style(single)
		if col == 2 && (p.AddOn == nil || p.AddOn.Status != "installed") {
			text.Style(warning)
		}
	}).Select(chosen).OnActivate(func(p client.DatabasePlatform) { open(p.ID) }).RowLabel(func(p client.DatabasePlatform) string { return p.Name }).Label("Platforms").Style(s.Grow(1))
	a.platformForm(editing, func(started string) { l.again(); run.Set(started) })
	a.following(run, l.again)
}

func (a *App) leftBehind(namespaces []string) {
	if len(namespaces) > 0 {
		a.warn("These empty namespaces are still in the cluster: " + strings.Join(namespaces, ", ") + ".")
	}
}

// platformFindings lists what keeps a cluster from serving databases, and what one
// should know.
func platformFindings(v client.DatabaseCheck) {
	if len(v.Problems) == 0 {
		ui.Text("The cluster can serve databases.").Style(s.FontWeight(s.Bold))
	}
	for _, f := range v.Problems {
		ui.Text(f.Text + ".").Style(warning).Selectable()
	}
	if len(v.Warnings) > 0 {
		ui.Text("You should know:").Style(muted)
	}
	for _, f := range v.Warnings {
		ui.Text(f.Text + ".").Selectable()
	}
	switch {
	case v.Nodes == 0:
	case v.Spread:
		ui.Text(counted(v.Nodes, "node takes", "nodes take") + " databases. The instances of one stand on different nodes of Proxmox.").Style(muted)
	case v.Hosts > 0:
		ui.Text(counted(v.Nodes, "node takes", "nodes take") + " databases, on " + counted(v.Hosts, "node", "nodes") + " of Proxmox. When one of these is off, all instances of a database can be away.").Style(muted)
	default:
		ui.Text(counted(v.Nodes, "node takes", "nodes take") + " databases. Nobody knows on which nodes of Proxmox they stand.").Style(muted)
	}
}

// platformForm is the dialog that makes or changes a platform. It stays open until the
// server has taken it, because a cluster often lacks something at first. saved gets the
// run that prepares the cluster, or "".
func (a *App) platformForm(open *ui.Signal[*client.DatabasePlatform], saved func(run string)) {
	ui.DialogFor(open, func(p *client.DatabasePlatform, panel ui.Element) {
		panel.Label("Platform").Style(s.Width(660))
		once, fresh := a.once(), p.ID == ""
		name, cluster, storage, target := ui.NewSignal(p.Name), ui.NewSignal(p.Cluster), ui.NewSignal(p.Storage), ui.NewSignal(p.Target)
		foreign, network, cidr, gateway, pool := ui.NewSignal(0), ui.NewSignal(p.Addresses.Range), ui.NewSignal(p.Addresses.CIDR), ui.NewSignal(p.Addresses.Gateway), ui.NewSignal(p.Addresses.Pool)
		if p.Addresses.Pool != "" {
			foreign.Set(1)
		}
		versions, days, keep := ui.NewSignal(strings.Join(p.Versions, ", ")), ui.NewSignal(itoa(p.Days)), ui.NewSignal(itoa(p.KeepDays))
		one, three := ui.NewSignal(slices.Contains(p.Instances, 1)), ui.NewSignal(slices.Contains(p.Instances, 3))
		sizes := ui.NewSignalFunc(p.Sizes, slices.Equal[[]client.DatabaseSize])
		sizeName, processors, memory := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
		public, networks, shared := ui.NewSignal(p.Allow.Addresses), ui.NewSignal(p.Allow.Networks), ui.NewSignal(strings.Join(p.Allow.Shared, ", "))
		found, busy := ui.NewSignal[*client.DatabaseCheck](nil), ui.NewSignal(false)

		// typed reads the form, or says what is missing in it.
		typed := func() (next client.DatabasePlatform, wrong string) {
			next = client.DatabasePlatform{ID: p.ID, Name: strings.TrimSpace(name.Peek()), Cluster: cluster.Peek(), Storage: strings.TrimSpace(storage.Peek()), Target: target.Peek(), Versions: commas(versions.Peek()), Sizes: sizes.Peek()}
			if foreign.Peek() == 1 {
				next.Addresses.Pool = strings.TrimSpace(pool.Peek())
			} else {
				next.Addresses = client.DatabaseAddresses{Range: strings.TrimSpace(network.Peek()), CIDR: strings.TrimSpace(cidr.Peek()), Gateway: strings.TrimSpace(gateway.Peek())}
			}
			for n, on := range map[int]*ui.Signal[bool]{1: one, 3: three} {
				if on.Peek() {
					next.Instances = append(next.Instances, n)
				}
			}
			slices.Sort(next.Instances)
			next.Allow.Addresses, next.Allow.Networks, next.Allow.Shared = public.Peek(), networks.Peek(), append([]string{}, commas(shared.Peek())...)
			back, ok := whole(days.Peek())
			stay, ok2 := whole(keep.Peek())
			if !ok || !ok2 || back == nil || stay == nil {
				return next, "Say for how many days backups stay."
			}
			next.Days, next.KeepDays = *back, *stay
			if strings.TrimSpace(sizeName.Peek()+processors.Peek()+memory.Peek()) != "" {
				return next, "Add the size you have typed, or empty its fields."
			}
			return next, ""
		}
		// send asks the server with what is typed. It says in the dialog why the cluster
		// does not fit.
		send := func(done string, f func(context.Context, *client.Client, client.DatabasePlatform) (*client.DatabaseCheck, error), after func()) {
			next, wrong := typed()
			if wrong != "" {
				a.notify(wrong)
				return
			}
			busy.Set(true)
			found.Set(nil)
			a.change(done, func(ctx context.Context, c *client.Client) error {
				check, err := f(ctx, c, next)
				var no *client.Unfit
				if errors.As(err, &no) {
					check = &no.DatabaseCheck
				}
				a.post(func() { busy.Set(false); found.Set(check) })
				return err
			}, after)
		}
		say := "New platform"
		if !fresh {
			say = "Change “" + p.Name + "”"
		}
		ui.Text(say).Style(title)
		ui.ScrollView().Style(s.MaxHeight(560), wide).Children(func() {
			ui.Column().Style(s.Gap(12), wide, s.Padding(0, 12, 0, 0)).Children(func() {
				ui.Field("Name", func() { ui.TextInput(name).Focus() }).Description("Tenants read it where they choose a platform.")
				type places struct{ clusters, buckets []client.Named }
				there := load(a, 0, func(ctx context.Context, c *client.Client) ([]places, error) {
					var v places
					kubes, err := c.Kubes(ctx)
					for _, k := range kubes {
						v.clusters = append(v.clusters, client.Named{ID: k.ID, Name: k.Name})
					}
					buckets, err2 := c.BackupTargets(ctx)
					for _, b := range buckets {
						v.buckets = append(v.buckets, client.Named{ID: b.ID, Name: b.Name})
					}
					return []places{v}, errors.Join(err, err2)
				})
				ui.Show(func() bool { return there.problem.Get() != "" }, func() { ui.Text(there.problem).Style(warning) })
				if fresh {
					choice("Kubernetes cluster", cluster, func() []client.Named { return there.now().clusters })()
					ui.Text("One of yours without projects and without other work. It gets no projects any more.").Style(muted)
				} else {
					fact("Kubernetes cluster", p.ClusterName)
				}
				beside(entry("Storage class", storage), choice("Bucket for backups", target, func() []client.Named { return there.now().buckets }))
				ui.Text("The storage class must let its volumes grow. The bucket is one of “Backup targets” that no cluster uses.").Style(muted)
				heading("Addresses of the databases")
				ui.Segmented(foreign, "A range for them", "A pool that is in the cluster")
				ui.DynamicOn(foreign.Get, func(at int) {
					if at == 1 {
						entry("Name of the pool", pool)()
						return
					}
					beside(func() { ui.Field("Range", func() { ui.TextInput(network).Placeholder("10.20.0.64/26") }) }, func() { ui.Field("Network", func() { ui.TextInput(cidr).Placeholder("10.20.0.0/24") }) }, func() { ui.Field("Gateway", func() { ui.TextInput(gateway).Placeholder("10.20.0.1") }) })
				})
				heading("What tenants can choose")
				ui.Field("Versions of PostgreSQL", func() { ui.TextInput(versions) }).Description("Major ones, with commas between them.")
				ui.Checkbox(one, "One instance")
				ui.Checkbox(three, "Three instances, which needs three nodes")
				entries(sizes, "No sizes yet.", databaseSize)
				beside(entry("Size", sizeName), entry("Processors", processors), entry("Memory in MiB", memory))
				ui.Row().Children(func() {
					ui.Button("Add size").Disabled(func() bool { return strings.TrimSpace(sizeName.Get()) == "" }).OnClick(func() {
						n, ok := whole(processors.Peek())
						m, ok2 := whole(memory.Peek())
						if !ok || !ok2 || n == nil || m == nil {
							a.notify("A size has a number of processors, and memory in MiB.")
							return
						}
						next := client.DatabaseSize{Name: strings.TrimSpace(sizeName.Peek()), VCPUs: *n, MemoryMB: *m}
						sizes.Set(append(slices.DeleteFunc(slices.Clone(sizes.Peek()), func(v client.DatabaseSize) bool { return v.Name == next.Name }), next))
						for _, f := range []*ui.Signal[string]{sizeName, processors, memory} {
							f.Set("")
						}
					})
				})
				heading("Backups")
				beside(entry("One can go back, in days", days), entry("After a deletion, in days", keep))
				heading("Who tenants can let in")
				ui.Checkbox(public, "Public addresses of their datacenter")
				ui.Checkbox(networks, "Networks of their datacenter")
				ui.Field("Everybody behind these addresses", func() { ui.TextInput(shared).Placeholder("none") }).Description("Addresses that many machines are translated to. Whoever lets them in lets in other tenants too.")
				ui.Text("Choose only what reaches the cluster with the address of the machine itself.").Style(muted)
			})
		})
		ui.DialogFor(found, func(v *client.DatabaseCheck, panel ui.Element) {
			say := "What the cluster lacks"
			if len(v.Problems) == 0 {
				say = "The cluster fits"
			}
			panel.Label(say).Style(s.Width(560))
			ui.Text(say).Style(title)
			ui.ScrollView().Style(s.MaxHeight(420), wide).Children(func() {
				ui.Column().Style(s.Gap(8), wide).Children(func() { platformFindings(*v) })
			})
			ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(func() { found.Set(nil) }) })
		})
		off := func() bool { return busy.Get() || strings.TrimSpace(name.Get()) == "" || cluster.Get() == "" }
		ui.Row().Style(buttons).Children(func() {
			ui.Show(busy, func() { ui.Spinner() })
			ui.Button("Cancel").OnClick(func() { open.Set(nil) })
			ui.Button("Check it").Disabled(off).OnClick(func() {
				send("The cluster was looked at", func(ctx context.Context, c *client.Client, next client.DatabasePlatform) (*client.DatabaseCheck, error) {
					v, err := c.CheckDatabasePlatform(ctx, next)
					if err != nil {
						return nil, err
					}
					return &v, nil
				}, nil)
			})
			ui.PrimaryButton("Save").Disabled(off).OnClick(func() {
				run := ""
				send("“"+strings.TrimSpace(name.Peek())+"” is saved", func(ctx context.Context, c *client.Client, next client.DatabasePlatform) (*client.DatabaseCheck, error) {
					v, err := c.SaveDatabasePlatform(ctx, once, next)
					if v.AddOn != nil && v.AddOn.Status != "installed" {
						run = v.AddOn.Run
					}
					return nil, err
				}, func() {
					open.Set(nil)
					saved(run)
				})
			})
		})
	})
}

func databaseSize(v client.DatabaseSize) string {
	return fmt.Sprintf("%s: %s, %s", v.Name, counted(v.VCPUs, "processor", "processors"), fromMB(float64(v.MemoryMB)))
}

// platform shows one platform.
func (a *App) platform(id string, back func()) {
	l := just(a, 0, func(ctx context.Context, c *client.Client) (client.DatabasePlatform, error) {
		return c.DatabasePlatform(ctx, id)
	})
	tab := ui.NewSignal(0)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(func() string { return l.now().Name }).Style(title, push)
	})
	ui.Tabs(tab, "The cluster", "Who may use it", "Its databases").Style(s.Padding(0, 12))
	settled(l, func(p client.DatabasePlatform) {
		ui.DynamicOn(tab.Get, func(at int) {
			switch at {
			case 0:
				a.platformCluster(p, l.again)
			case 1:
				a.databaseGrants(p, l.again)
			case 2:
				a.tenantDatabases(p)
			}
		})
	})
}

func (a *App) platformCluster(p client.DatabasePlatform, again func()) {
	ui.Row().Style(bar).Children(func() {
		ui.Text("State: "+platformState(p)).Style(push, s.FontWeight(s.Bold))
		ui.Button("Look again").OnClick(again)
	})
	ui.ScrollView().Style(s.Grow(1)).Children(func() {
		ui.Column().Style(s.Gap(6), s.Padding(4, 12)).Children(func() {
			if p.Check != nil {
				platformFindings(*p.Check)
			}
			heading("How it is set")
			var sizes []string
			for _, v := range p.Sizes {
				sizes = append(sizes, databaseSize(v))
			}
			var instances []string
			for _, n := range p.Instances {
				instances = append(instances, itoa(n))
			}
			fact("Kubernetes cluster", p.ClusterName)
			fact("Storage class", p.Storage)
			fact("Bucket for backups", p.TargetName)
			fact("Addresses", cmp.Or(p.Addresses.Range, "the pool "+p.Addresses.Pool))
			fact("Versions", strings.Join(p.Versions, ", "))
			fact("Instances", strings.Join(instances, " or "))
			fact("Sizes", strings.Join(sizes, "; "))
			fact("One can go back", counted(p.Days, "day", "days"))
			fact("Backups of deleted ones", counted(p.KeepDays, "day", "days"))
			var lets []string
			if p.Allow.Addresses {
				lets = append(lets, "public addresses")
			}
			if p.Allow.Networks {
				lets = append(lets, "networks")
			}
			if len(p.Allow.Shared) > 0 {
				lets = append(lets, "everybody behind "+strings.Join(p.Allow.Shared, ", "))
			}
			fact("Tenants can let in", cmp.Or(strings.Join(lets, ", "), "nobody"))
		})
	})
}

func (a *App) databaseGrants(p client.DatabasePlatform, again func()) {
	rows := ui.NewSignalFunc(p.Grants, nil)
	id := func(g client.DatabaseGrant) string { return g.VDC }
	chosen, editing, q := ui.NewSignal(""), ui.NewSignal[*client.DatabaseGrant](nil), questions()
	current := ui.NewMemoFunc(func() *client.DatabaseGrant { return pick(rows.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Let a datacenter use it").OnClick(func() {
			editing.Set(&client.DatabaseGrant{DatabaseRoom: client.DatabaseRoom{Databases: 5, VCPUs: 8, MemoryMB: 16384, StorageGB: 200}})
		})
		ui.Button("Change").Disabled(none).OnClick(func() { g := *current.Peek(); editing.Set(&g) })
		ui.Button("Take it away").Disabled(none).OnClick(func() {
			g := *current.Peek()
			q.ask("Take the platform from “"+g.VDCName+"”?", "It can have no databases there any more. It is refused while it has some, or backups of deleted ones.", func() {
				var left []string
				a.change("“"+g.VDCName+"” does not use the platform any more", func(ctx context.Context, c *client.Client) (err error) {
					left, err = c.RevokeDatabases(ctx, p, g.VDC)
					return err
				}, func() { a.leftBehind(left); again() })
			})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(again)
	})
	if len(p.Grants) == 0 {
		ui.Text("No datacenter may use it yet.").Style(muted, s.Padding(8, 12))
	}
	of := func(used, most int, unit string) string { return itoa(used) + " of " + itoa(most) + unit }
	ui.Table(rows, id, []ui.TableColumn{{Title: "Datacenter", MinWidth: 140}, {Title: "Tenant", MinWidth: 140}, {Title: "Databases", Width: 100, Align: s.End}, {Title: "Processors", Width: 110, Align: s.End}, {Title: "Memory", Width: 170, Align: s.End}, {Title: "Storage", Width: 150, Align: s.End}}, func(g client.DatabaseGrant, col int) {
		ui.Text([...]string{g.VDCName, g.TenantName, of(g.Used.Databases, g.Databases, ""), of(g.Used.VCPUs, g.VCPUs, ""), of(g.Used.MemoryMB, g.MemoryMB, " MiB"), of(g.Used.StorageGB, g.StorageGB, " GiB")}[col]).Style(single)
	}).Select(chosen).RowLabel(func(g client.DatabaseGrant) string { return g.VDCName }).Label("Who may use it").Style(s.Grow(1))
	ui.DialogFor(editing, func(g *client.DatabaseGrant, panel ui.Element) {
		panel.Label("Databases of a datacenter").Style(s.Width(480))
		vdc := ui.NewSignal(g.VDC)
		next := g.DatabaseRoom
		fields := []struct {
			label string
			to    *int
			text  *ui.Signal[string]
		}{{"Databases", &next.Databases, nil}, {"Processors", &next.VCPUs, nil}, {"Memory in MiB", &next.MemoryMB, nil}, {"Storage in GiB", &next.StorageGB, nil}}
		if g.VDC == "" {
			ui.Text("Let a datacenter use “" + p.Name + "”").Style(title)
			choice("Datacenter", vdc, a.vdcsFor().list.Get)()
		} else {
			ui.Text("Databases of “" + g.VDCName + "”").Style(title)
		}
		ui.Text("At most, all its databases together. Each instance counts. A lower number takes nothing away.").Style(muted)
		for i := range fields {
			fields[i].text = ui.NewSignal(itoa(*fields[i].to))
		}
		beside(entry(fields[0].label, fields[0].text), entry(fields[1].label, fields[1].text))
		beside(entry(fields[2].label, fields[2].text), entry(fields[3].label, fields[3].text))
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { editing.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return vdc.Get() == "" }).OnClick(func() {
				for _, f := range fields {
					n, ok := whole(f.text.Peek())
					if !ok || n == nil || *n < 0 {
						a.notify("Limits are whole numbers.")
						return
					}
					*f.to = *n
				}
				of, most := vdc.Peek(), next
				editing.Set(nil)
				a.change("The datacenter may have "+counted(most.Databases, "database", "databases"), func(ctx context.Context, c *client.Client) error { return c.GrantDatabases(ctx, p, of, most) }, again)
			})
		})
	})
}

func (a *App) tenantDatabases(p client.DatabasePlatform) {
	l := load(a, readEvery, func(ctx context.Context, c *client.Client) ([]client.TenantDatabase, error) {
		return c.TenantDatabases(ctx, p)
	})
	id := func(d client.TenantDatabase) string { return d.ID }
	chosen, opened, gone := ui.NewSignal(""), ui.NewSignal[*client.TenantDatabase](nil), losses()
	current := ui.NewMemoFunc(func() *client.TenantDatabase { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	// unless switches a button off for databases that do not fit it.
	unless := func(fits func(client.TenantDatabase) bool) func() bool {
		return func() bool { d := current.Get(); return d == nil || !fits(*d) }
	}
	whose := func(d client.TenantDatabase) string {
		if d.Owner.VDCName == "" {
			return "a datacenter that is deleted"
		}
		return "“" + d.Owner.VDCName + "” of " + d.Owner.TenantName
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Details").Disabled(unless(func(client.TenantDatabase) bool { return true })).OnClick(func() { d := *current.Peek(); opened.Set(&d) })
		ui.Button("Delete").Disabled(unless(func(d client.TenantDatabase) bool { return d.State != client.DatabaseKept })).OnClick(func() {
			d, without := *current.Peek(), ui.NewSignal(false)
			gone.Set(&loss{name: d.Name, what: "Delete the database “" + d.Name + "”?", label: "Delete it", lost: "It belongs to " + whose(d) + ". A last backup is taken first, and all backups stay for " + counted(p.KeepDays, "day", "days") + ". What is written after the last backup is lost.",
				more: func() {
					ui.Checkbox(without, "Without a last backup")
					ui.Show(without.Get, func() { ui.Text("All that was written since the backup before is lost then.").Style(warning) })
				},
				do: func() {
					skip := without.Peek()
					a.change("“"+d.Name+"” is being deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteDatabase(ctx, p, d, skip) }, l.again)
				}})
		})
		ui.Button("Remove its backups").Disabled(unless(func(d client.TenantDatabase) bool { return d.State == client.DatabaseKept })).OnClick(func() {
			d := *current.Peek()
			text := "The database is deleted already, and these backups are its only copy."
			if !d.Over {
				text += " Its tenant was told that it can restore them until " + at(d.KeptUntil) + "."
			}
			gone.Set(&loss{name: d.Name, what: "Remove the backups of “" + d.Name + "”?", label: "Remove them", lost: text, do: func() {
				a.change("The backups of “"+d.Name+"” are being removed", func(ctx context.Context, c *client.Client) error { return c.DeleteDatabaseBackups(ctx, p, d) }, l.again)
			}})
		})
		ui.Button("Take it over").Disabled(unless(func(d client.TenantDatabase) bool { return d.State != client.DatabaseKept })).OnClick(func() {
			d, fresh := *current.Peek(), ui.NewSignal(false)
			gone.Set(&loss{name: d.Name, mild: true, what: "Is “" + d.Name + "” there again?", label: "Take it over", lost: "After somebody has set the cluster back, or restored an object by hand, ProxCenter takes the object with its label as this database, and writes all of its settings again: who may connect, its size and its address.",
				more: func() { ui.Checkbox(fresh, "Give it a new address, because something else has its own") },
				do: func() {
					other := fresh.Peek()
					a.change("“"+d.Name+"” is taken over", func(ctx context.Context, c *client.Client) error { return c.SettleDatabase(ctx, p, d, true, other) }, l.again)
				}})
		})
		ui.Button("It is gone").Disabled(unless(func(d client.TenantDatabase) bool { return d.State == client.DatabaseLost })).OnClick(func() {
			d := *current.Peek()
			gone.Set(&loss{name: d.Name, what: "Is “" + d.Name + "” gone for good?", label: "It is gone", lost: "Its tenant then sees it as deleted, and can restore its backups for " + counted(p.KeepDays, "day", "days") + ". It is refused while its object is in the cluster.", do: func() {
				a.change("“"+d.Name+"” is gone, and its backups stay", func(ctx context.Context, c *client.Client) error { return c.SettleDatabase(ctx, p, d, false, false) }, l.again)
			}})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No databases.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 120}, {Title: "Datacenter", MinWidth: 130}, {Title: "Tenant", MinWidth: 120}, {Title: "State", MinWidth: 190}, {Title: "Backups stay until", Width: 190}, {Title: "What is wrong", MinWidth: 240}}, func(d client.TenantDatabase, col int) {
		until := ""
		if d.KeptUntil != nil {
			if until = at(d.KeptUntil); d.Over {
				until += ", over"
			}
		}
		text := ui.Text([...]string{d.Name, cmp.Or(d.Owner.VDCName, "deleted"), cmp.Or(d.Owner.TenantName, "deleted"), cmp.Or(databaseStates[d.State], d.State), until, d.Problem}[col]).Style(single)
		if col == 5 || col == 3 && slices.Contains([]string{"down", "full", "failed", client.DatabaseLost, client.DatabaseUnknown}, d.State) {
			text.Style(warning)
		}
	}).Select(chosen).OnActivate(func(d client.TenantDatabase) { opened.Set(&d) }).RowLabel(func(d client.TenantDatabase) string { return d.Name }).Label("Its databases").Style(s.Grow(1))
	a.insideDatabase(p, opened, l.again)
}

// insideDatabase is the dialog with the place of a database, and the log of its last
// work, which its tenant does not read.
func (a *App) insideDatabase(p client.DatabasePlatform, open *ui.Signal[*client.TenantDatabase], done func()) {
	ui.DialogFor(open, func(d *client.TenantDatabase, panel ui.Element) {
		panel.Label("Database").Style(s.Width(820), s.MaxWidth(820))
		l := just(a, 3*time.Second, func(ctx context.Context, c *client.Client) (client.DatabaseInside, error) {
			return c.DatabaseInside(ctx, p, d.ID)
		})
		ui.Text(d.Name).Style(title)
		l.failed()
		ui.DynamicOn(func() string {
			v := l.now()
			return fmt.Sprint(v.ID, v.State, v.Problem, v.Serving, v.Host, at(v.Backups.Last), v.Backups.Problem, v.UID)
		}, func(string) {
			v := ui.Untrack(l.now)
			if v.ID == "" {
				return
			}
			fact("State", cmp.Or(databaseStates[v.State], v.State))
			if v.Problem != "" {
				ui.Text(v.Problem).Style(warning).Selectable()
			}
			fact("PostgreSQL", v.Version)
			fact("Size", fmt.Sprintf("%s, %d GiB, %d of %s", databaseSize(v.Size), v.StorageGB, v.Serving, counted(v.Instances, "instance answers", "instances answer")))
			if v.Disk != nil {
				fact("Its fullest disk", itoa(*v.Disk)+" %")
			}
			if v.Host != "" {
				fact("Address", v.Host+":"+itoa(v.Port))
			}
			fact("Last backup", at(v.Backups.Last))
			if v.Backups.Problem != "" {
				ui.Text(v.Backups.Problem + ".").Style(warning)
			}
			fact("In the cluster", v.ClusterName+", "+v.Namespace+"/"+v.Object)
			fact("Identifier", v.UID)
		})
		ui.Show(func() bool { return l.now().Run != nil }, func() {
			run := func() client.KubeRun {
				if r := l.now().Run; r != nil {
					return *r
				}
				return client.KubeRun{}
			}
			heading("Its last work")
			ui.Text(func() string { r := run(); return r.Title + ": " + strings.ToLower(runState(r)) }).Style(muted)
			ui.Show(func() bool { return run().Problem != "" }, func() { ui.Text(func() string { return run().Problem }).Style(warning).Selectable() })
			workLog(run)
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Show(func() bool { r := l.now().Run; return r != nil && r.CanGoOn && l.now().Owner.VDC != "" }, func() {
				ui.Button("Go on with the work").OnClick(func() {
					v := ui.Untrack(l.now)
					a.change("The work goes on", func(ctx context.Context, c *client.Client) error { return c.ContinueDatabase(ctx, v) }, func() { l.again(); done() })
				})
			})
			ui.PrimaryButton("Close").OnClick(func() { open.Set(nil) })
		})
	})
}
