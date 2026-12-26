package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/client/sealed"
)

var (
	side    = s.Of(s.Width(220), s.Height(s.Fill), s.Background(s.Palette.Surface))
	content = s.Of(s.Grow(1), s.Height(s.Fill), s.Align(s.Stretch))
	bar     = s.Of(s.Padding(8, 12), s.Gap(8), s.Align(s.Center))
	cards   = s.Of(s.Padding(12), s.Gap(12), s.Wrap(true))
	tile    = s.Of(s.Padding(16), s.Gap(4), s.MinWidth(150), s.Grow(1), s.Radius(10), s.Background(s.Palette.Surface))
	big     = s.Of(s.FontSize(28), s.FontWeight(s.Bold))
	single  = s.Of(s.SingleLine(true))
	push    = s.Of(s.Grow(1))
)

func itoa(n int) string { return strconv.Itoa(n) }

// page is a part of the app.
type page struct {
	in        string // its section
	id, title string
	view      func(*App)
}

// The sections of the sidebar, in their order.
const (
	machines   = "Machines"
	hosts      = "Hosts"
	moving     = "From other platforms"
	copies     = "Backup"
	happens    = "What happens"
	kubernetes = "Kubernetes"
	provider   = "Provider"
	setup      = "Setup"
)

var sections = []string{machines, hosts, moving, copies, happens, kubernetes, provider, setup}

// newSections returns which sections are unfolded. Not everyone needs the last
// ones, and all of them do not fit on a small screen.
func newSections() map[string]*ui.Signal[bool] {
	out := map[string]*ui.Signal[bool]{}
	for _, s := range sections {
		out[s] = ui.NewSignal(s != kubernetes && s != provider)
	}
	return out
}

var native = []page{
	{in: machines, id: "overview", title: "Overview", view: (*App).overview},
	{in: machines, id: "guests", title: "Guests", view: (*App).guests},
	{in: machines, id: "busiest", title: "Busiest guests", view: (*App).busiest},
	{in: machines, id: "assistant", title: "Assistant", view: (*App).assistant},
	{in: machines, id: "images", title: "Images", view: (*App).images},
	{in: hosts, id: "nodes", title: "Nodes", view: (*App).nodes},
	{in: hosts, id: "balance", title: "Balance", view: (*App).balance},
	{in: hosts, id: "updates", title: "Updates", view: (*App).updateRuns},
	{in: hosts, id: "weaknesses", title: "Weaknesses", view: (*App).weaknesses},
	{in: hosts, id: "storage", title: "Storage", view: (*App).storage},
	{in: hosts, id: "ceph", title: "Ceph", view: (*App).cephs},
	{in: hosts, id: "networks", title: "Networks", view: (*App).networks},
	{in: hosts, id: "topology", title: "Topology", view: (*App).topology},
	{in: hosts, id: "firewall", title: "Firewall", view: (*App).firewalls},
	{in: hosts, id: "zones", title: "Guest zones", view: (*App).guestZones},
	{in: moving, id: "foreign", title: "Other machines", view: (*App).foreign},
	{in: moving, id: "migrations", title: "Migrations", view: (*App).migrations},
	{in: moving, id: "batches", title: "Batches", view: (*App).batches},
	{in: moving, id: "preparing", title: "Preparation", view: (*App).preparing},
	{in: copies, id: "backups", title: "Backup servers", view: (*App).backups},
	{in: copies, id: "jobs", title: "Backup jobs", view: (*App).jobs},
	{in: copies, id: "drills", title: "Restore drills", view: (*App).drills},
	{in: copies, id: "replication", title: "Replication", view: (*App).replication},
	{in: copies, id: "recovery", title: "Recovery plans", view: (*App).recovery},
	{in: copies, id: "uncovered", title: "Without a backup", view: (*App).uncovered},
	{in: copies, id: "restored", title: "Restored files", view: (*App).restored},
	{in: happens, id: "tasks", title: "Running tasks", view: (*App).tasks},
	{in: happens, id: "taskhistory", title: "Task history", view: (*App).taskHistory},
	{in: happens, id: "events", title: "Events", view: (*App).events},
	{in: happens, id: "changes", title: "Changes", view: (*App).changeLog},
	{in: happens, id: "alerts", title: "Alerts", view: (*App).alerts},
	{in: happens, id: "rules", title: "Alert rules", view: (*App).alerting},
	{in: happens, id: "incidents", title: "Incidents", view: (*App).incidents},
	{in: happens, id: "levels", title: "Service levels", view: (*App).levels},
	{in: happens, id: "reports", title: "Reports", view: (*App).reports},
	{in: happens, id: "audit", title: "Audit log", view: (*App).audit},
	{in: kubernetes, id: "kubernetes", title: "Kubernetes clusters", view: (*App).kubernetes},
	{in: kubernetes, id: "broken", title: "Problems", view: (*App).fleet},
	{in: kubernetes, id: "runs", title: "Work on clusters", view: (*App).kubeRuns},
	{in: kubernetes, id: "registries", title: "Image registries", view: (*App).imageRegistries},
	{in: kubernetes, id: "targets", title: "Backup targets", view: (*App).backupTargets},
	{in: provider, id: "tenants", title: "Tenants", view: (*App).tenants},
	{in: provider, id: "vdcs", title: "Virtual datacenters", view: (*App).vdcs},
	{in: provider, id: "shared", title: "Shared networks", view: (*App).sharedNetworks},
	{in: provider, id: "policies", title: "Storage policies", view: (*App).policies},
	{in: provider, id: "publicips", title: "Public addresses", view: (*App).publicPools},
	{in: provider, id: "balancers", title: "Load balancers", view: (*App).balancers},
	{in: provider, id: "dns", title: "DNS servers", view: (*App).dnsServers},
	{in: provider, id: "databases", title: "Databases", view: (*App).databasePlatforms},
	{in: provider, id: "graphics", title: "Graphics cards", view: (*App).graphics},
	{in: provider, id: "sites", title: "Sites", view: (*App).sites},
	{in: provider, id: "costs", title: "Costs", view: (*App).costs},
	{in: provider, id: "compliance", title: "Compliance", view: (*App).compliance},
	{in: setup, id: "connections", title: "Connections", view: (*App).connections},
	{in: setup, id: "users", title: "Users", view: (*App).users},
	{in: setup, id: "roles", title: "Rights", view: (*App).kinds},
	{in: setup, id: "signin", title: "Sign-in", view: (*App).signingIn},
	{in: setup, id: "programs", title: "Programs", view: (*App).programs},
	{in: setup, id: "notices", title: "Notices", view: (*App).posts},
	{in: setup, id: "server", title: "Server", view: (*App).server},
}

func (a *App) main() {
	// Of another tenant, or of someone else.
	a.talk, a.keys = newTalk(), ui.NewSignalFunc([]*sealed.Key(nil), nil)
	ui.Row().Style(fill).Children(func() {
		ui.Column().Style(side).Children(func() {
			ui.Sidebar(a.page, func() {
				for _, section := range sections {
					ui.SidebarSection(section, a.unfolded[section], func() {
						for _, p := range native {
							if p.in == section {
								ui.SidebarItem(p.id, nil, p.title)
							}
						}
					})
				}
			}).Label("Pages").Style(s.Width(s.Fill), s.Grow(1))
			a.whereIWork()
			ui.Row().Style(bar).Children(func() {
				ui.Button(func() string { return cmp.Or(a.user.Get().Name, a.user.Get().Email) }).OnClick(func() { a.page.Set("me") }).Style(single, push)
				ui.Button("Sign out").OnClick(a.signOut)
			})
		})
		ui.Column().Style(content).Children(func() {
			ui.Show(func() bool { return a.stale.Get() != "" }, func() {
				ui.Row().Style(bar).Children(func() {
					ui.Text(a.stale).Style(warning, push)
					ui.Button("Try again").OnClick(func() { a.refresh(true) })
				})
			})
			a.notices()
			a.sending()
			a.pauses()
			a.passOn()
			ui.DynamicOn(a.page.Get, func(id string) {
				if id == "me" {
					a.me()
				} else if i := slices.IndexFunc(native, func(p page) bool { return p.id == id }); i >= 0 {
					native[i].view(a)
				}
			})
		})
	})
}

// head is the row above a page.
func (a *App) head(name string, more func()) {
	ui.Row().Style(bar).Children(func() {
		ui.Text(name).Style(title)
		ui.Box().Style(push)
		if more != nil {
			more()
		}
		ui.Button("Refresh").OnClick(func() { a.refresh(true) })
	})
}

func (a *App) overview() {
	a.head("Overview", nil)
	number := func(label string, value func(client.Stats) string) {
		ui.Column().Style(tile).Children(func() {
			ui.Text(func() string {
				if inv := a.inventory.Get(); inv != nil {
					return value(inv.Stats)
				}
				return "–"
			}).Style(big).Label(label)
			ui.Text(label).Style(muted)
		})
	}
	ui.Row().Style(cards).Children(func() {
		number("Clusters", func(t client.Stats) string { return itoa(t.Clusters) })
		number("Nodes online", func(t client.Stats) string { return fmt.Sprintf("%d of %d", t.Online, t.Nodes) })
		number("Guests running", func(t client.Stats) string { return fmt.Sprintf("%d of %d", t.Running, t.Guests) })
		number("Backup servers", func(t client.Stats) string { return itoa(t.Servers) })
		number("Backups", func(t client.Stats) string { return itoa(t.Backups) })
	})
	clusters := ui.NewMemoFunc(func() []client.Cluster {
		if inv := a.inventory.Get(); inv != nil {
			return inv.Clusters
		}
		return nil
	}, nil)
	ui.Table(clusters, func(c client.Cluster) string { return c.ID }, []ui.TableColumn{{Title: "Cluster", MinWidth: 160}, {Title: "Status", Width: 120}, {Title: "Nodes", Width: 80, Align: s.End}, {Title: "Ceph", Width: 140}}, func(c client.Cluster, col int) {
		text := [...]string{c.Name, c.Status, itoa(len(c.Nodes)), "–"}
		if c.CephHealth != nil {
			text[3] = *c.CephHealth
		}
		ui.Text(text[col]).Style(single)
	}).RowLabel(func(c client.Cluster) string { return c.Name }).Label("Clusters").Style(s.Grow(1))
}

var guestColumns = []ui.TableColumn{
	{Title: "ID", Width: 70, Sortable: true, Align: s.End}, {Title: "Name", MinWidth: 130, Sortable: true}, {Title: "Tags", Width: 100}, {Title: "Kind", Width: 85, Sortable: true}, {Title: "State", Width: 90, Sortable: true},
	{Title: "Cluster", Width: 110, Sortable: true}, {Title: "Node", Width: 90, Sortable: true}, {Title: "CPU", Width: 75, Sortable: true, Align: s.End},
	{Title: "Memory", Width: 140, Sortable: true, Align: s.End}, {Title: "Up", Width: 85, Sortable: true, Align: s.End},
}

func sortGuests(rows []Row, by ui.SortOrder) {
	slices.SortStableFunc(rows, func(a, b Row) int {
		var d int
		switch by.Column {
		case "Name":
			d = strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		case "Kind":
			d = strings.Compare(a.Kind, b.Kind)
		case "State":
			d = strings.Compare(a.Status, b.Status)
		case "Cluster":
			d = strings.Compare(a.ClusterName, b.ClusterName)
		case "Node":
			d = strings.Compare(a.Node, b.Node)
		case "CPU":
			d = cmp.Compare(a.CPU, b.CPU)
		case "Memory":
			d = cmp.Compare(a.Memory, b.Memory)
		case "Up":
			d = cmp.Compare(a.Uptime, b.Uptime)
		}
		if by.Descending {
			d = -d
		}
		return cmp.Or(d, cmp.Compare(a.VMID, b.VMID))
	})
}

// finds reports whether every word of a search is somewhere in a guest.
func finds(r Row, search string) bool {
	return has(search, itoa(r.VMID), r.Name, r.Node, r.ClusterName, r.Pool, r.Tags, r.Status)
}

func (a *App) guests() {
	ui.DynamicOn(a.opened.Get, func(key [2]string) {
		if r := pick(guestsOf(a.inventory.Peek()), Row.key, key); r != nil {
			a.guest(*r)
		} else {
			a.guestList()
		}
	})
}

func (a *App) guestList() {
	order := ui.NewSignal(ui.SortOrder{Column: "Name"})
	chosen := ui.NewSignal([2]string{})
	only := ui.NewSignal(false)
	marks := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Favorite, error) { return c.Favorites(ctx) })
	shown := ui.NewMemoFunc(func() []Row {
		search, few, marked := a.search.Get(), only.Get(), marks.list.Get()
		rows := guestsOf(a.inventory.Get())
		for i, r := range rows {
			rows[i].Marked = slices.ContainsFunc(marked, func(f client.Favorite) bool { return f.Is(r.ref()) })
		}
		rows = slices.DeleteFunc(rows, func(r Row) bool { return !finds(r, search) || few && !r.Marked })
		sortGuests(rows, order.Get())
		return rows
	}, nil)
	// The one the buttons act on, as long as it is there and shown.
	current := ui.NewMemoFunc(func() *Row { return pick(shown.Get(), Row.key, chosen.Get()) }, nil)
	q := questions()
	do := func(r Row, action string) {
		if action == client.Start {
			a.power(r, action)
			return
		}
		q.ask(verb[action]+" “"+r.Name+"”?", consequence[action], func() { a.power(r, action) })
	}

	creating := ui.NewSignal(false)
	a.creating(creating)
	a.head("Guests", func() {
		ui.Text(func() string { return itoa(len(shown.Get())) }).Style(muted)
		ui.Checkbox(only, "Only favorites")
		ui.SearchField(a.search).Label("Search guests").Style(s.Width(240))
		ui.Button("New guest").OnClick(func() { creating.Set(true) })
	})
	details := func(r Row) { a.opened.Set(r.key()) }
	mark := func(r Row) {
		if !r.Marked {
			a.change("“"+r.Name+"” is a favorite", func(ctx context.Context, c *client.Client) error { return c.Mark(ctx, r.ref(), r.Name) }, marks.again)
			return
		}
		all := slices.DeleteFunc(slices.Clone(marks.list.Peek()), func(f client.Favorite) bool { return !f.Is(r.ref()) })
		a.change("“"+r.Name+"” is no favorite any more", func(ctx context.Context, c *client.Client) error { return c.Unmark(ctx, all) }, marks.again)
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Details").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			if r := current.Peek(); r != nil {
				details(*r)
			}
		})
		for _, action := range []string{client.Start, client.Shutdown, client.Reboot, client.Stop} {
			ui.Button(verb[action]).Disabled(func() bool { r := current.Get(); return r == nil || !may(*r, action) }).OnClick(func() {
				if r := current.Peek(); r != nil {
					do(*r, action)
				}
			})
		}
		ui.Button(func() string {
			if r := current.Get(); r != nil && r.Marked {
				return "No favorite"
			}
			return "Favorite"
		}).Disabled(func() bool { return current.Get() == nil }).OnClick(func() { mark(*current.Peek()) })
	})
	table := ui.Table(shown, Row.key, guestColumns, func(r Row, col int) {
		name := r.Name
		if r.Marked {
			name = "★ " + name
		}
		ui.Text([...]string{itoa(r.VMID), name, strings.Join(tags(r.Guest), ", "), kinds[r.Kind], r.Status, r.ClusterName, r.Node, percent(r.CPU, r.Status), memory(r), since(r.Uptime)}[col]).Style(single)
	}).Sort(order).Select(chosen).OnActivate(details).RowLabel(func(r Row) string { return r.Name }).Label("Guests")
	table.CellMenu(func(m *ui.Menu, r Row, _ int) {
		m.Item("Details").OnClick(func() { details(r) })
		for _, action := range []string{client.Start, client.Shutdown, client.Reboot, client.Stop, client.Reset} {
			if may(r, action) {
				m.Item(verb[action]).OnClick(func() { do(r, action) })
			}
		}
	})
	table.Rows.KeepOffset(true) // the order can change with each look
	table.Style(s.Grow(1))
}

var (
	kinds = map[string]string{"qemu": "VM", "lxc": "Container"}
	verb  = map[string]string{client.Start: "Start", client.Shutdown: "Shut down", client.Reboot: "Restart", client.Stop: "Stop now", client.Reset: "Reset"}

	consequence = map[string]string{
		client.Shutdown: "Its system is asked to shut down.", client.Reboot: "Its system is asked to restart.",
		client.Stop: "It stops at once, like pulling the plug. What it has not saved is lost.", client.Reset: "It restarts at once, like pressing the reset button. What it has not saved is lost.",
	}
)

// may reports whether an action makes sense for a guest now. The server checks
// the rights.
func may(r Row, action string) bool {
	switch {
	case r.Template:
		return false
	case action == client.Start:
		return r.Status == "stopped"
	case action == client.Reset && r.Kind != "qemu":
		return false
	}
	return r.Status == "running" || r.Status == "paused" && action == client.Stop
}

func percent(share float64, status string) string {
	if status != "running" && status != "online" {
		return "–"
	}
	return fmt.Sprintf("%.1f %%", 100*share)
}

func size(bytes float64) string {
	for _, unit := range []string{"B", "KB", "MB", "GB"} {
		if bytes < 1024 {
			return fmt.Sprintf("%.4g %s", bytes, unit)
		}
		bytes /= 1024
	}
	return fmt.Sprintf("%.4g TB", bytes)
}

func memory(r Row) string {
	if r.Status != "running" {
		return size(r.MaxMemory)
	}
	return size(r.Memory) + " of " + size(r.MaxMemory)
}

func since(seconds float64) string {
	d := time.Duration(seconds) * time.Second
	switch {
	case d <= 0:
		return "–"
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

// host is a node with its cluster.
type host struct {
	client.Node
	cluster, clusterName string
}

func (h host) key() [2]string { return [2]string{h.cluster, h.Name} }

func (a *App) nodes() {
	opened := ui.NewSignal([2]string{}) // the node whose details show
	ui.DynamicOn(opened.Get, func(key [2]string) {
		if h := pick(hostsOf(a.inventory.Peek()), host.key, key); h != nil {
			a.node(*h, func() { opened.Set([2]string{}) })
			return
		}
		a.nodeList(func(h host) { opened.Set(h.key()) })
	})
}

func hostsOf(inv *client.Inventory) (out []host) {
	if inv == nil {
		return nil
	}
	for _, c := range inv.Clusters {
		for _, n := range c.Nodes {
			out = append(out, host{n, c.ID, c.Name})
		}
	}
	return out
}

func (a *App) nodeList(open func(host)) {
	a.head("Nodes", nil)
	shown := ui.NewMemoFunc(func() []host { return hostsOf(a.inventory.Get()) }, nil)
	chosen := ui.NewSignal([2]string{})
	current := ui.NewMemoFunc(func() *host { return pick(shown.Get(), host.key, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Details").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			if h := current.Peek(); h != nil {
				open(*h)
			}
		})
		ui.Button("Shell").Disabled(func() bool { h := current.Get(); return h == nil || h.Status != "online" }).OnClick(func() {
			if h := current.Peek(); h != nil {
				a.openShell(*h)
			}
		})
	})
	columns := []ui.TableColumn{{Title: "Node", MinWidth: 140}, {Title: "Cluster", Width: 140}, {Title: "Status", Width: 90}, {Title: "CPU", Width: 80, Align: s.End}, {Title: "Memory", Width: 160, Align: s.End}, {Title: "Guests", Width: 80, Align: s.End}, {Title: "Up", Width: 90, Align: s.End}}
	ui.Table(shown, host.key, columns, func(h host, col int) {
		ui.Text([...]string{h.Name, h.clusterName, h.Status, percent(h.CPU, h.Status), size(h.Memory) + " of " + size(h.MaxMemory), itoa(len(h.Guests)), since(h.Uptime)}[col]).Style(single)
	}).Select(chosen).OnActivate(open).RowLabel(func(h host) string { return h.Name }).Label("Nodes").Style(s.Grow(1))
}

func (a *App) backups() {
	a.head("Backup servers", nil)
	type store struct {
		server, name string
		used, total  float64
		backups      int
	}
	shown := ui.NewMemoFunc(func() (out []store) {
		if inv := a.inventory.Get(); inv != nil {
			for _, b := range inv.Backups {
				for _, d := range b.Datastores {
					out = append(out, store{b.Name, d.Name, d.Used, d.Total, d.Backups})
				}
			}
		}
		return out
	}, nil)
	columns := []ui.TableColumn{{Title: "Datastore", MinWidth: 140}, {Title: "Server", Width: 160}, {Title: "Used", Width: 180, Align: s.End}, {Title: "Backups", Width: 90, Align: s.End}}
	ui.Table(shown, func(d store) [2]string { return [2]string{d.server, d.name} }, columns, func(d store, col int) {
		ui.Text([...]string{d.name, d.server, size(d.used) + " of " + size(d.total), itoa(d.backups)}[col]).Style(single)
	}).RowLabel(func(d store) string { return d.name }).Label("Datastores").Style(s.Grow(1))
}
