package app

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

const kubesEvery = time.Minute

var (
	mono  = s.Of(s.Font("Menlo"), s.FontSize(12))
	paper = s.Of(s.Width(s.Fill), s.Background(s.Palette.Surface), s.Radius(6), s.Padding(8))
)

// kubeRef names the cluster whose details show.
type kubeRef struct{ id, name string }

// kubernetes shows the clusters, or one of them.
func (a *App) kubernetes() {
	opened := ui.NewSignal(kubeRef{})
	ui.DynamicOn(opened.Get, func(k kubeRef) {
		if k.id != "" {
			a.kube(k, func() { opened.Set(kubeRef{}) })
		} else {
			a.kubes(opened.Set)
		}
	})
}

var kubeStates = map[string]string{"healthy": "Healthy", "degraded": "Some nodes are down", "unreachable": "Does not answer", "auth_failed": "Refuses the credential", "unknown": "Not known"}

func count(n *int) string {
	if n == nil {
		return "–"
	}
	return itoa(*n)
}

func at(t *time.Time) string {
	if t == nil {
		return "–"
	}
	return clock(*t)
}

func (a *App) kubes(open func(kubeRef)) {
	l := load(a, kubesEvery, func(ctx context.Context, c *client.Client) ([]client.Kube, error) { return c.Kubes(ctx) })
	id, name := func(k client.Kube) string { return k.ID }, func(k client.Kube) string { return k.Name }
	chosen, joining, removing, renaming := ui.NewSignal(""), ui.NewSignal[*client.Kube](nil), ui.NewSignal[*client.Kube](nil), ui.NewSignal[*client.Kube](nil)
	left, building, run := ui.NewSignal[*client.Leftovers](nil), ui.NewSignal(false), ui.NewSignal("")
	current := ui.NewMemoFunc(func() *client.Kube { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	with := func(f func(client.Kube)) func() {
		return func() {
			if k := current.Peek(); k != nil {
				f(*k)
			}
		}
	}
	show := func(k client.Kube) { open(kubeRef{k.ID, k.Name}) }
	ui.Row().Style(bar).Children(func() {
		ui.Text("Kubernetes clusters").Style(title, push)
		a.forEveryKube()
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Open").Disabled(none).OnClick(with(show))
		ui.Button("Check").Disabled(none).OnClick(with(func(k client.Kube) {
			c := a.client
			var now client.Kube
			a.work(func(ctx context.Context) (err error) { now, err = c.CheckKube(ctx, k.ID); return err }, func(err error) {
				switch {
				case client.SignedOut(err):
					a.leave(sessionOver)
				case err != nil:
					a.notify(err.Error())
				default:
					a.notify(k.Name + ": " + strings.ToLower(cmp.Or(kubeStates[now.State], now.State)))
					l.again()
				}
			})
		}))
		ui.Button("Rename").Disabled(none).OnClick(with(func(k client.Kube) { renaming.Set(&k) }))
		ui.Button("Replace the credential").Disabled(none).OnClick(with(func(k client.Kube) { joining.Set(&k) }))
		ui.Button("Remove").Disabled(none).OnClick(with(func(k client.Kube) {
			removing.Set(&k)
		}))
		ui.Box().Style(push)
		ui.Button("Add a cluster").OnClick(func() { joining.Set(&client.Kube{}) })
		ui.Button("Build a cluster").OnClick(func() { building.Set(true) })
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No Kubernetes clusters. Add one with its kubeconfig, or with its address and a token, or let ProxCenter build one.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 110}, {Title: "State", Width: 150}, {Title: "Version", Width: 110}, {Title: "Nodes", Width: 75, Align: s.End}, {Title: "Pods", Width: 60, Align: s.End}, {Title: "Address", MinWidth: 180}, {Title: "Asked", Width: 145}}, func(k client.Kube, col int) {
		nodes := count(k.Health.Total)
		if k.Health.Ready != nil {
			nodes = count(k.Health.Ready) + " of " + nodes
		}
		t := ui.Text([...]string{k.Name, cmp.Or(kubeStates[k.State], k.State), k.Version, nodes, count(k.Pods), k.Server, at(k.Asked)}[col]).Style(single)
		if col == 1 && (k.State == "unreachable" || k.State == "auth_failed") {
			t.Style(warning)
		}
	}).Select(chosen).OnActivate(show).RowLabel(name).Label("Kubernetes clusters").Style(s.Grow(1))

	a.removingKube(removing, func(rest client.Leftovers) {
		l.again()
		if len(rest.Items) > 0 {
			left.Set(&rest)
		}
	})
	a.building(building, run)
	a.following(run, l.again)
	a.joiningKube(joining, l.again)
	a.naming(renaming, l.again)
	ui.DialogFor(left, func(rest *client.Leftovers, panel ui.Element) {
		panel.Label("What stays behind").Style(s.Width(620), s.MaxWidth(620))
		commands := strings.Join(append(append([]string{}, rest.Commands...), rest.ClusterCommands...), "\n")
		ui.Text("Some things stay behind").Style(title)
		ui.Text("ProxCenter could not or must not delete these itself: " + strings.Join(rest.Items, ", ") + ".")
		if commands != "" {
			ui.Text("These commands delete them. Those with “pveum” and “pvesm” are for a Proxmox node, the others for kubectl.")
			ui.ScrollView().Style(paper, s.Height(160)).Children(func() { ui.Text(commands).Style(mono).Selectable() })
		}
		ui.Row().Style(buttons).Children(func() {
			if commands != "" {
				ui.Button("Copy the commands").OnClick(a.copies(commands, "The commands are copied"))
			}
			ui.PrimaryButton("Close").OnClick(func() { left.Set(nil) })
		})
	})
}

// copies puts a text on the clipboard and says so.
func (a *App) copies(text, done string) func() {
	return func() {
		ui.Current().WriteClipboardThen(text, func(err error) {
			if err != nil {
				done = "It was not copied: " + err.Error()
			}
			a.notify(done)
		})
	}
}

// typed is a deletion that needs a name typed.
type typed struct {
	title, detail, name, button string
	do                          func()
}

// typing asks for the name of what is lost.
func (a *App) typing(opened *ui.Signal[*typed]) {
	ui.DialogFor(opened, func(t *typed, panel ui.Element) {
		panel.Label("Are you sure?").Style(s.Width(460))
		name := ui.NewSignal("")
		do := func() {
			if name.Peek() != t.name {
				return
			}
			opened.Set(nil)
			t.do()
		}
		ui.Text(t.title).Style(title)
		ui.Text(t.detail)
		ui.Field("Type its name to go on", func() { ui.TextInput(name).Placeholder(t.name).OnSubmit(do).Focus() })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton(t.button).Disabled(func() bool { return name.Get() != t.name }).OnClick(do)
		})
	})
}

// removingKube asks before a cluster is forgotten, and whether its machines go too.
func (a *App) removingKube(opened *ui.Signal[*client.Kube], done func(client.Leftovers)) {
	ui.DialogFor(opened, func(k *client.Kube, panel ui.Element) {
		panel.Label("Are you sure?").Style(s.Width(480))
		name, machines := ui.NewSignal(""), ui.NewSignal(false)
		ui.Text("Remove the cluster “" + k.Name + "”?").Style(title)
		ui.Text("ProxCenter forgets the cluster with its projects, the roles in them and the kubectl access it gave.")
		if k.Source == "deployed" {
			ui.Checkbox(machines, "Destroy its machines too")
			ui.Text(func() string {
				if machines.Get() {
					return "Everything in the cluster is lost for good, with the disks of its machines."
				}
				return "The cluster keeps running on its machines. ProxCenter forgets the key it signs in to them with."
			}).Style(warning)
		} else {
			ui.Text("The cluster and what runs in it stay.")
		}
		ui.Field("Type its name to go on", func() { ui.TextInput(name).Placeholder(k.Name).Focus() })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Remove it").Disabled(func() bool { return name.Get() != k.Name }).OnClick(func() {
				all := machines.Peek()
				opened.Set(nil)
				if all {
					a.notify("The machines of “" + k.Name + "” are being destroyed")
				}
				var rest client.Leftovers
				a.change("“"+k.Name+"” is removed", func(ctx context.Context, c *client.Client) (err error) {
					rest, err = c.RemoveKube(ctx, k.ID, all)
					return err
				}, func() { done(rest) })
			})
		})
	})
}

func (a *App) naming(opened *ui.Signal[*client.Kube], done func()) {
	ui.DialogFor(opened, func(k *client.Kube, panel ui.Element) {
		panel.Label("Rename").Style(s.Width(380))
		name := ui.NewSignal(k.Name)
		save := func() {
			next := strings.TrimSpace(name.Peek())
			if next == "" {
				return
			}
			opened.Set(nil)
			a.change("It is called “"+next+"” now", func(ctx context.Context, c *client.Client) error { return c.RenameKube(ctx, k.ID, next) }, done)
		}
		ui.Text("Rename “" + k.Name + "”").Style(title)
		ui.Field("New name", func() { ui.TextInput(name).OnSubmit(save).Focus() }).Description("Only ProxCenter uses it. The cluster does not change.")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return strings.TrimSpace(name.Get()) == "" }).OnClick(save)
		})
	})
}

// joining is the dialog that adds a cluster, or gives one another credential.
// What it holds goes with it.
func (a *App) joiningKube(opened *ui.Signal[*client.Kube], done func()) {
	ui.DialogFor(opened, func(k *client.Kube, panel ui.Element) {
		panel.Label("Kubernetes cluster").Style(s.Width(600), s.MaxWidth(600))
		how, name, text, server, token, ca := ui.NewSignal(0), ui.NewSignal(k.Name), ui.NewSignal(""), ui.NewSignal(k.Server), ui.NewSignal(""), ui.NewSignal("")
		insecure, place, problem, busy := ui.NewSignal(k.Insecure), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(false)
		found := ui.NewSignal[*client.KubeCheck](nil)
		isNew, open := k.ID == "", true
		ui.OnCleanup(func() { open = false })
		config := func() string {
			if how.Get() == 0 {
				return text.Get()
			}
			return client.TokenConfig(server.Get(), token.Get(), ca.Get(), insecure.Get())
		}
		ready := func() bool {
			if how.Get() == 0 {
				return strings.TrimSpace(text.Get()) != ""
			}
			return strings.TrimSpace(server.Get()) != "" && strings.TrimSpace(token.Get()) != ""
		}
		// What was tried counts only as long as nothing changes.
		ui.Watch(func() [2]string { return [2]string{config(), fmt.Sprint(insecure.Get())} }, func(_, _ [2]string) {
			place.Set("")
			found.Set(nil)
			problem.Set("")
		})
		check := func(name string) {
			if busy.Peek() {
				return
			}
			busy.Set(true)
			problem.Set("")
			c, text, skip := a.client, ui.Untrack(config), insecure.Peek()
			var got client.KubeCheck
			a.work(func(ctx context.Context) (err error) { got, err = c.CheckConfig(ctx, text, name, skip); return err }, func(err error) {
				if !open {
					return
				}
				busy.Set(false)
				switch {
				case client.SignedOut(err):
					a.leave(sessionOver)
				case err != nil:
					problem.Set(err.Error())
				case text == ui.Untrack(config): // nobody changed it meanwhile
					place.Set(got.Preview.Context)
					found.Set(&got)
					problem.Set(got.Problem())
				}
			})
		}
		heading, button := "Add a Kubernetes cluster", "Add it"
		if !isNew {
			heading, button = "New credential for “"+k.Name+"”", "Replace it"
		}
		ui.Text(heading).Style(title)
		if isNew {
			ui.Field("Name", func() { ui.TextInput(name).Focus() })
		}
		ui.Segmented(how, "Kubeconfig", "Address and token")
		ui.DynamicOn(how.Get, func(h int) {
			if h == 0 {
				ui.Field("Text of the kubeconfig", func() { ui.TextArea(text).Placeholder("apiVersion: v1").Style(mono, s.Height(150), s.Width(s.Fill)) }).
					Description("It must hold a token or a client certificate. One that runs a program to sign in does not work.")
				return
			}
			beside(func() {
				ui.Field("Address", func() { ui.TextInput(server).Placeholder("https://10.0.0.10:6443") })
			}, func() {
				ui.Field("Token", func() { ui.TextInput(token).Password(true).Placeholder("") })
			})
			ui.Text("The token is of a service account that may manage the cluster.").Style(muted)
			ui.Field("Certificate authority of the cluster", func() {
				ui.TextArea(ca).Placeholder("-----BEGIN CERTIFICATE-----").Style(mono, s.Height(80), s.Width(s.Fill))
			})
		})
		ui.Checkbox(insecure, "Do not check the certificate of the cluster")
		ui.Show(insecure, func() {
			ui.Text("Anyone between the server and the cluster can then read the credential.").Style(warning)
		})
		ui.DynamicOn(found.Get, func(f *client.KubeCheck) {
			if f == nil {
				return
			}
			if len(f.Contexts) > 1 {
				ui.Field("Context", func() {
					use := ui.NewSignal(place.Peek())
					ui.Select(use, f.Contexts).Style(s.Width(s.Fill))
					ui.Watch(use.Get, func(name, _ string) {
						if name != place.Peek() {
							check(name)
						}
					})
				})
			}
			if f.Answer.Error == "" {
				nodes := "It keeps its nodes from this credential."
				if f.Answer.Total != nil {
					nodes = fmt.Sprintf("%d of %d nodes are ready.", f.Answer.Ready, *f.Answer.Total)
				}
				ui.Text(f.Preview.Server + " answers. It runs Kubernetes " + f.Answer.Version + ". " + nodes)
			}
		})
		ui.Show(func() bool { return problem.Get() != "" }, func() { ui.Text(problem).Style(warning) })
		ui.Row().Style(buttons).Children(func() {
			ui.Show(busy, func() { ui.Spinner() })
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.Button("Try it").Disabled(func() bool { return busy.Get() || !ready() }).OnClick(func() { check(place.Peek()) })
			ui.PrimaryButton(button).Disabled(func() bool {
				f := found.Get()
				return busy.Get() || f == nil || f.Answer.Error != "" || strings.TrimSpace(name.Get()) == ""
			}).OnClick(func() {
				name, text, place, skip := strings.TrimSpace(name.Peek()), ui.Untrack(config), place.Peek(), insecure.Peek()
				opened.Set(nil)
				if isNew {
					a.change("“"+name+"” is added", func(ctx context.Context, c *client.Client) error {
						id, err := c.AddKube(ctx, name, text, place, skip)
						if err == nil {
							_, _ = c.CheckKube(ctx, id) // so that the list knows its state
						}
						return err
					}, done)
					return
				}
				a.change("“"+k.Name+"” has a new credential", func(ctx context.Context, c *client.Client) error {
					err := c.ReplaceConfig(ctx, k.ID, text, place, skip)
					if err == nil {
						_, _ = c.CheckKube(ctx, k.ID)
					}
					return err
				}, done)
			})
		})
	})
}

// kubeView is what the pages of one cluster share.
type kubeView struct {
	a         *App
	id, name  string
	namespace *ui.Signal[string] // "" is all
	names     *loaded[string]    // of the namespaces
	opened    *ui.Signal[client.KubeRef]
	trail     []client.KubeRef // where Back leads
	tab       string           // to show first of the next object
	asking    *ui.Signal[*asked]
	changed   *ui.Signal[int]    // counts what was added, so that lists are read again
	run       *ui.Signal[string] // the run that shows, "" for none
}

// open shows an object.
func (k *kubeView) open(r client.KubeRef) {
	r.Cluster = k.id
	if now := k.opened.Peek(); now.Name != "" {
		k.trail = append(k.trail, now)
	}
	k.opened.Set(r)
}

func (k *kubeView) back() {
	var last client.KubeRef
	if n := len(k.trail); n > 0 {
		last, k.trail = k.trail[n-1], k.trail[:n-1]
	}
	k.opened.Set(last)
}

// do asks the server for a change and says how it went.
func (k *kubeView) do(done string, f func(context.Context, *client.Client) error, after func()) {
	k.a.change(done, f, after)
}

// places are the namespaces to choose from, after all of them.
func (k *kubeView) places() []string { return append([]string{""}, k.names.list.Get()...) }

type kubePage struct {
	title string
	view  func(*kubeView)
}

// kubePages are the pages of a cluster, in groups.
var kubePages = []struct {
	title string
	pages []kubePage
}{
	{"Objects", []kubePage{
		{"Workloads", func(k *kubeView) {
			k.objects("deployment", "statefulset", "daemonset", "job", "cronjob", "replicaset", "hpa")
		}},
		{"Pods", func(k *kubeView) { k.objects("pod") }},
		{"Services and ingress", func(k *kubeView) { k.objects("service", "ingress") }},
		{"Config", func(k *kubeView) { k.objects("configmap", "secret") }},
		{"Storage", func(k *kubeView) { k.objects("pvc", "pv", "storageclass") }},
		{"Nodes", func(k *kubeView) { k.objects("node") }},
		{"Events", (*kubeView).happened},
	}},
	{"Applications", []kubePage{{"By application", (*kubeView).applications}, {"GitOps", (*kubeView).gitOps}, {"Helm releases", (*kubeView).releases}}},
	{"Use and costs", []kubePage{{"Use now", (*kubeView).use}, {"Costs", (*kubeView).costs}}},
	{"Safety", []kubePage{{"Rules", (*kubeView).rules}, {"Broken rules", (*kubeView).violations}, {"Network rules", (*kubeView).network}, {"Traffic", (*kubeView).traffic}, {"Vulnerabilities", (*kubeView).vulnerabilities}}},
	{"Copies", []kubePage{{"Application backups", (*kubeView).saved}, {"Database", (*kubeView).database}}},
	{"Cluster", []kubePage{{"Machines", (*kubeView).machines}, {"Version", (*kubeView).version}, {"Add-ons", (*kubeView).addOns}, {"Work", func(k *kubeView) { k.follows(k.a.runs(k.id, k.run)) }}}},
	{"People", []kubePage{{"Projects", (*kubeView).projects}, {"Namespaces", (*kubeView).spaces}, {"kubectl", (*kubeView).kubectl}}},
}

// kube shows one cluster.
func (a *App) kube(at kubeRef, back func()) { a.kubeAt(at, client.KubeRef{}, back) }

// kubeAt shows one cluster, and an object of it first when that has a name.
func (a *App) kubeAt(at kubeRef, first client.KubeRef, back func()) {
	k := &kubeView{a: a, id: at.id, name: at.name, namespace: ui.NewSignal(""), opened: ui.NewSignal(client.KubeRef{}), asking: ui.NewSignal[*asked](nil), changed: ui.NewSignal(0), run: ui.NewSignal("")}
	if first.Name != "" {
		k.opened.Set(first)
	}
	k.names = load(a, 0, func(ctx context.Context, c *client.Client) ([]string, error) { return c.Namespaces(ctx, at.id) })
	group, writing := ui.NewSignal(0), ui.NewSignal(false)
	tabs := make([]*ui.Signal[int], len(kubePages))
	titles := make([]string, len(kubePages))
	for i, g := range kubePages {
		tabs[i], titles[i] = ui.NewSignal(0), g.title
	}
	ui.DynamicOn(k.opened.Get, func(r client.KubeRef) {
		if r.Name != "" {
			k.object(r)
			return
		}
		ui.Row().Style(bar).Children(func() {
			ui.Button("Back").OnClick(back)
			ui.Text(at.name).Style(title, single, push)
			ui.SelectNamed(k.namespace, k.places, func(name string) string { return cmp.Or(name, "All namespaces") }).Label("Namespace").Style(s.MaxWidth(240))
			ui.Button("Add from YAML").OnClick(func() { writing.Set(true) })
		})
		if len(titles) > 1 {
			ui.Row().Style(s.Padding(0, 12, 4)).Children(func() { ui.Segmented(group, titles...) })
		}
		ui.DynamicOn(group.Get, func(g int) {
			names, views := make([]string, len(kubePages[g].pages)), make([]func(), len(kubePages[g].pages))
			for i, p := range kubePages[g].pages {
				names[i], views[i] = p.title, func() { p.view(k) }
			}
			ui.Tabs(tabs[g], names...).Style(s.Padding(0, 12))
			ui.TabPanels(tabs[g], views...).Style(s.Grow(1), s.Align(s.Stretch))
		})
	})
	k.importing(writing)
	k.containers()
	a.following(k.run, func() { k.changed.Update(func(n int) int { return n + 1 }) })
}
