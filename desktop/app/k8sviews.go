package app

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/chart"
	"github.com/egoist/mygo/ui/editor"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// just reads one thing instead of a list.
func just[T any](a *App, every time.Duration, read func(context.Context, *client.Client) (T, error)) *loaded[T] {
	return load(a, every, func(ctx context.Context, c *client.Client) ([]T, error) {
		v, err := read(ctx, c)
		if err != nil {
			return nil, err
		}
		return []T{v}, nil
	})
}

// now returns what was read last, or the zero value.
func (l *loaded[T]) now() (v T) {
	for _, v = range l.list.Get() {
		break
	}
	return v
}

// failed shows why something was not read, and that it is not there yet.
func (l *loaded[T]) failed() {
	ui.Show(func() bool { return l.problem.Get() != "" }, func() { ui.Text(l.problem).Style(warning, s.Padding(8, 12)) })
	ui.Show(func() bool { return l.first.Get() }, func() { ui.Text("Reading…").Style(muted, s.Padding(8, 12)) })
}

// named takes the first word a map has for a code, or the code itself.
func named(words map[string]string, code string) string { return cmp.Or(words[code], code) }

var healths = map[string]string{"healthy": "Runs well", "degraded": "Partly down", "unhealthy": "Down", "idle": "Does not run", "progressing": "At work", "suspended": "Paused", "missing": "Not there", "unknown": "Not known", "none": "–"}

// tiedBy say what ties the workloads of an application together.
var tiedBy = map[string]string{"argocd": "Argo CD", "flux": "Flux", "helm": "Helm", "label": "a label", "ungrouped": "its name"}

func (k *kubeView) applications() {
	l := load(k.a, objectsEvery, func(ctx context.Context, c *client.Client) ([]client.Application, error) {
		return c.Applications(ctx, k.id)
	})
	system, search := ui.NewSignal(false), ui.NewSignal("")
	key := func(v client.Application) string { return v.Source + "/" + v.Name }
	shown := ui.NewMemoFunc(func() []client.Application {
		return slices.DeleteFunc(slices.Clone(l.list.Get()), func(v client.Application) bool {
			in := k.namespace.Get()
			return v.System && !system.Get() || !has(search.Get(), v.Name, places(v)) ||
				in != "" && !slices.Contains(strings.Split(places(v), ", "), in)
		})
	}, nil)
	chosen, opened := ui.NewSignal(""), ui.NewSignal[*client.Application](nil)
	open := func(v client.Application) { opened.Set(&v) }
	ui.Row().Style(bar).Children(func() {
		details(shown, key, chosen, open)
		ui.Checkbox(system, "Also those of the system")
		ui.Box().Style(push)
		ui.SearchField(search).Label("Search these").Style(s.Width(200))
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No applications.")
	ui.Table(shown, key, []ui.TableColumn{{Title: "Application", MinWidth: 160}, {Title: "State", Width: 120}, {Title: "Pods", Width: 90}, {Title: "Version", Width: 130}, {Title: "Namespaces", MinWidth: 150}, {Title: "Known from", Width: 110}}, func(v client.Application, col int) {
		t := ui.Text([...]string{v.Name, named(healths, v.Health), fmt.Sprintf("%d of %d", v.Ready, v.Desired), strings.Join(v.Versions, ", "), places(v), named(tiedBy, v.Source)}[col]).Style(single)
		if col == 1 && (v.Health == "unhealthy" || v.Health == "degraded") {
			t.Style(warning)
		}
	}).Select(chosen).OnActivate(open).RowLabel(func(v client.Application) string { return v.Name }).Label("Applications").Style(s.Grow(1))
	ui.DialogFor(opened, func(v *client.Application, panel ui.Element) {
		panel.Label("Application").Style(s.Width(700), s.MaxWidth(700))
		var rows [][]string
		var refs []client.KubeRef
		for _, i := range v.Instances {
			for _, w := range i.Workloads {
				rows = append(rows, []string{w.Name, words(w.Kind), w.Namespace, named(healths, w.Health), fmt.Sprintf("%d of %d", w.Ready, w.Desired), w.Version})
				refs = append(refs, client.KubeRef{Kind: strings.ToLower(w.Kind), Namespace: w.Namespace, Name: w.Name})
			}
		}
		ui.Text(v.Name).Style(title)
		ui.Text("Choose one to see more of it.").Style(muted)
		ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(340)).Children(func() {
			small([]string{"Name", "Kind", "Namespace", "State", "Pods", "Version"}, rows, func(i int) {
				if _, known := kubeKinds[refs[i].Kind]; known {
					opened.Set(nil)
					k.open(refs[i])
				}
			})
		})
		ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(func() { opened.Set(nil) }) })
	})
}

// details is a button that opens the chosen row, as a double click does.
func details[T any](rows interface{ Get() []T }, key func(T) string, chosen *ui.Signal[string], open func(T)) {
	current := func() *T { return pick(rows.Get(), key, chosen.Get()) }
	ui.Button("Details").Disabled(func() bool { return current() == nil }).OnClick(func() {
		if v := ui.Untrack(current); v != nil {
			open(*v)
		}
	})
}

// places lists the namespaces of an application.
func places(v client.Application) string {
	var out []string
	for _, i := range v.Instances {
		if !slices.Contains(out, i.Namespace) {
			out = append(out, i.Namespace)
		}
	}
	return strings.Join(out, ", ")
}

var syncs = map[string]string{"synced": "Same", "out_of_sync": "Differs", "outofsync": "Differs", "failed": "Failed", "unknown": "Not known", "none": "–"}

func (k *kubeView) gitOps() {
	tools := ui.NewSignal(client.Tools{})
	c := ui.Current()
	l := load(k.a, objectsEvery, func(ctx context.Context, on *client.Client) ([]client.GitRow, error) {
		rows, have, err := on.GitOps(ctx, k.id)
		c.Post(func() { tools.Set(have) })
		return rows, err
	})
	q := questions()
	key := func(v client.GitRow) string { return v.Kind + "/" + v.Namespace + "/" + v.Name }
	chosen, opened := ui.NewSignal(""), ui.NewSignal[*client.GitRow](nil)
	current := ui.NewMemoFunc(func() *client.GitRow { return pick(l.list.Get(), key, chosen.Get()) }, nil)
	open := func(v client.GitRow) { opened.Set(&v) }
	ui.Row().Style(bar).Children(func() {
		details(l.list, key, chosen, open)
		for _, b := range []struct{ label, action, title, detail, done string }{
			{"Sync now", "sync", "Bring “%s” up to date?", "The cluster becomes like the repository. What someone changed by hand in the cluster can be lost.", "“%s” is brought up to date"},
			{"Pause", "suspend", "Pause “%s”?", "Changes in the repository no longer reach the cluster until you resume it.", "“%s” is paused"},
			{"Resume", "resume", "Resume “%s”?", "The cluster follows the repository again. What someone changed by hand in the cluster can be lost.", "“%s” follows the repository again"},
		} {
			ui.Button(b.label).Disabled(func() bool { v := current.Get(); return v == nil || !slices.Contains(v.Actions, b.action) }).OnClick(func() {
				if v := current.Peek(); v != nil {
					row := *v
					q.ask(fmt.Sprintf(b.title, row.Name), b.detail, func() {
						k.do(fmt.Sprintf(b.done, row.Name), func(ctx context.Context, c *client.Client) error { return c.GitDo(ctx, k.id, row, b.action) }, l.again)
					})
				}
			})
		}
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.DynamicOn(tools.Get, func(t client.Tools) {
		if t.Argo || t.Flux {
			l.shows("Argo CD or Flux is here, and keeps nothing yet.")
		} else {
			l.shows("Neither Argo CD nor Flux is in this cluster. They keep a cluster like it is written down in a repository.")
		}
	})
	ui.Table(l.list, key, []ui.TableColumn{{Title: "Name", MinWidth: 120}, {Title: "Kind", Width: 120}, {Title: "Repository", Width: 90}, {Title: "State", Width: 100}, {Title: "From", MinWidth: 190}, {Title: "Version", Width: 110}, {Title: "Changed", Width: 140}}, func(v client.GitRow, col int) {
		state := named(healths, v.Health)
		if v.Suspended {
			state = "Paused"
		}
		t := ui.Text([...]string{v.Name, words(v.Kind), named(syncs, v.Sync), state, v.Source, v.Revision, clock(v.Updated.Time)}[col]).Style(single)
		if col == 2 && v.Sync == "failed" || col == 3 && (v.Health == "degraded" || v.Health == "missing") {
			t.Style(warning)
		}
	}).Select(chosen).OnActivate(open).RowLabel(func(v client.GitRow) string { return v.Name }).Label("GitOps").Style(s.Grow(1))

	ui.DialogFor(opened, func(v *client.GitRow, panel ui.Element) {
		panel.Label("Details").Style(s.Width(780), s.MaxWidth(780))
		d := just(k.a, 0, func(ctx context.Context, c *client.Client) (client.GitDetail, error) {
			return c.GitDetail(ctx, k.id, *v)
		})
		ui.Text(v.Name).Style(title)
		if v.Message != "" {
			ui.Text(v.Message).Style(warning)
		}
		fact("Comes from", v.Source)
		fact("Folder", v.Path)
		fact("Goes to", v.Into)
		d.failed()
		ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(380)).Children(func() {
			ui.DynamicOn(func() bool { return len(d.list.Get()) > 0 }, func(there bool) {
				if !there {
					return
				}
				v := d.list.Peek()[0]
				var conditions, resources, history [][]string
				for _, c := range v.Conditions {
					conditions = append(conditions, []string{words(c.Type), c.Status, c.Message, clock(c.At.Time)})
				}
				for _, r := range v.Resources {
					resources = append(resources, []string{r.Name, words(r.Kind), r.Namespace, named(syncs, strings.ToLower(r.Sync)), named(healths, strings.ToLower(r.Health))})
				}
				for _, h := range v.History {
					history = append(history, []string{h.Revision, clock(h.At.Time), h.By, cmp.Or(words(h.Status), "–")})
				}
				for _, part := range []struct {
					title   string
					columns []string
					rows    [][]string
				}{{"What it keeps", []string{"Name", "Kind", "Namespace", "Repository", "State"}, resources}, {"State", []string{"What", "Holds", "Message", "Since"}, conditions}, {"Earlier versions", []string{"Version", "When", "By", "Result"}, history}} {
					if len(part.rows) > 0 {
						ui.Text(part.title).Style(section)
						small(part.columns, part.rows, nil)
					}
				}
			})
		})
		ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(func() { opened.Set(nil) }) })
	})
}

// releaseWords are the states of Helm.
var releaseWords = map[string]string{"deployed": "Installed", "failed": "Failed", "superseded": "Replaced", "uninstalled": "Removed", "uninstalling": "Being removed", "pending-install": "Being installed", "pending-upgrade": "Being changed", "pending-rollback": "Going back", "unknown": "Not known"}

func (k *kubeView) releases() {
	l := load(k.a, objectsEvery, func(ctx context.Context, c *client.Client) ([]client.Release, error) { return c.Releases(ctx, k.id) })
	key := func(v client.Release) string { return v.Namespace + "/" + v.Name }
	shown := ui.NewMemoFunc(func() []client.Release {
		in := k.namespace.Get()
		return slices.DeleteFunc(slices.Clone(l.list.Get()), func(v client.Release) bool { return in != "" && v.Namespace != in })
	}, nil)
	chosen, opened := ui.NewSignal(""), ui.NewSignal[*client.Release](nil)
	installing, upgrading, rolling, sure := ui.NewSignal(false), ui.NewSignal[*client.Release](nil), ui.NewSignal[*client.Release](nil), losses()
	open := func(v client.Release) { opened.Set(&v) }
	k.follows(l.again)
	with := func(name string, fits func(client.Release) bool, f func(client.Release)) {
		current := func() *client.Release { return pick(shown.Get(), key, chosen.Get()) }
		ui.Button(name).Disabled(func() bool { v := current(); return v == nil || !fits(*v) }).OnClick(func() {
			if v := ui.Untrack(current); v != nil {
				f(*v)
			}
		})
	}
	every := func(client.Release) bool { return true }
	ui.Row().Style(bar).Children(func() {
		details(shown, key, chosen, open)
		with("Upgrade", every, func(v client.Release) { upgrading.Set(&v) })
		with("Go back", func(v client.Release) bool { return v.Revision > 1 }, func(v client.Release) { rolling.Set(&v) })
		with("Uninstall", every, func(v client.Release) {
			sure.Set(&loss{name: v.Name, what: "Uninstall “" + v.Name + "”?", label: "Uninstall it", lost: "What Helm made for it in “" + v.Namespace + "” is deleted, also its secrets and settings. Volumes of a database may go too.", do: func() {
				k.starts(func(ctx context.Context, c *client.Client) (string, error) {
					return c.UninstallRelease(ctx, k.id, v.Namespace, v.Name)
				})
			}})
		})
		ui.Button("Install an application").OnClick(func() { installing.Set(true) })
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	k.charts(installing)
	k.upgrading(upgrading)
	k.rolling(rolling)
	l.shows("Helm installed nothing here.")
	ui.Table(shown, key, []ui.TableColumn{{Title: "Release", MinWidth: 140}, {Title: "Namespace", Width: 130}, {Title: "State", Width: 110}, {Title: "Chart", MinWidth: 140}, {Title: "Application", Width: 100}, {Title: "Changed", Width: 140}, {Title: "Version", Width: 70, Align: s.End}}, func(v client.Release, col int) {
		t := ui.Text([...]string{v.Name, v.Namespace, named(releaseWords, v.Status), strings.TrimSpace(v.Chart + " " + v.Version), v.AppVersion, clock(v.Updated.Time), itoa(v.Revision)}[col]).Style(single)
		if col == 2 && v.Status == "failed" {
			t.Style(warning)
		}
	}).Select(chosen).OnActivate(open).RowLabel(func(v client.Release) string { return v.Name }).Label("Helm releases").Style(s.Grow(1))

	ui.DialogFor(opened, func(v *client.Release, panel ui.Element) {
		panel.Label("Release").Style(s.Width(860), s.MaxWidth(860))
		history := load(k.a, 0, func(ctx context.Context, c *client.Client) ([]client.Release, error) {
			return c.ReleaseHistory(ctx, k.id, v.Namespace, v.Name)
		})
		at, what := ui.NewSignal(itoa(v.Revision)), ui.NewSignal(0)
		numbers := func() []string {
			out := []string{}
			for _, r := range history.list.Get() {
				out = append(out, itoa(r.Revision))
			}
			if len(out) == 0 {
				out = []string{itoa(v.Revision)}
			}
			return out
		}
		ui.Text(v.Name).Style(title)
		ui.Row().Style(s.Gap(12), s.Width(s.Fill), s.Align(s.Center)).Children(func() {
			ui.Segmented(what, "Values", "All values", "What it made", "Notes")
			ui.Box().Style(push)
			ui.SelectNamed(at, numbers, func(n string) string { return "Version " + n }).Label("Version")
		})
		ui.Text(func() string {
			for _, r := range history.list.Get() {
				if itoa(r.Revision) == at.Get() {
					return named(releaseWords, r.Status) + " on " + clock(r.Updated.Time) + ". " + r.Description
				}
			}
			return " "
		}).Style(muted, single)
		ui.DynamicOn(at.Get, func(n string) {
			revision, _ := strconv.Atoi(n)
			d := just(k.a, 0, func(ctx context.Context, c *client.Client) (client.ReleaseDetail, error) {
				return c.ReleaseRevision(ctx, k.id, v.Namespace, v.Name, revision)
			})
			d.failed()
			ui.DynamicOn(func() [2]int { return [2]int{len(d.list.Get()), what.Get()} }, func(at [2]int) {
				if at[0] == 0 {
					return
				}
				v := d.list.Peek()[0]
				text := [...]string{v.Values, v.Computed, v.Manifest, v.Notes}[at[1]]
				if strings.TrimSpace(text) == "" {
					text = [...]string{"# Nobody gave values.", "# The chart has no values.", "# This cannot be shown without its secrets.", "The chart has no notes."}[at[1]]
				}
				st := source(text, "Text of the release", true)
				if at[1] == 3 {
					st.Buffer.SetLanguage(nil)
				}
				editor.View(st).Style(s.Width(s.Fill), s.Height(360))
			})
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Text("Passwords and other secrets are hidden.").Style(muted, push)
			ui.PrimaryButton("Close").OnClick(func() { opened.Set(nil) })
		})
	})
}

func (k *kubeView) vulnerabilities() {
	found := ui.NewSignal(true)
	c := ui.Current()
	l := load(k.a, 0, func(ctx context.Context, on *client.Client) ([]client.Flaws, error) {
		all, there, err := on.Vulnerabilities(ctx, k.id)
		c.Post(func() { found.Set(there || err != nil) })
		return all, err
	})
	key := func(v client.Flaws) string { return v.Namespace + "/" + v.Name }
	shown := ui.NewMemoFunc(func() []client.Flaws {
		in := k.namespace.Get()
		return slices.DeleteFunc(slices.Clone(l.list.Get()), func(v client.Flaws) bool { return in != "" && v.Namespace != in })
	}, nil)
	chosen, opened := ui.NewSignal(""), ui.NewSignal[*client.Flaws](nil)
	open := func(v client.Flaws) { opened.Set(&v) }
	ui.Row().Style(bar).Children(func() {
		details(shown, key, chosen, open)
		ui.Text("Known weak spots in the images that run.").Style(muted, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.DynamicOn(found.Get, func(there bool) {
		if there {
			l.shows("The scanner has no reports yet.")
		} else {
			l.shows("Nothing looks for them in this cluster. The Trivy operator does.")
		}
	})
	number := func(n int) string {
		if n == 0 {
			return "–"
		}
		return itoa(n)
	}
	ui.Table(shown, key, []ui.TableColumn{{Title: "Image", MinWidth: 220}, {Title: "Runs in", MinWidth: 100}, {Title: "Namespace", Width: 100}, {Title: "Critical", Width: 75, Align: s.End}, {Title: "High", Width: 60, Align: s.End}, {Title: "Medium", Width: 80, Align: s.End}, {Title: "Low", Width: 50, Align: s.End}, {Title: "Looked at", Width: 140}}, func(v client.Flaws, col int) {
		t := ui.Text([...]string{v.Image, v.Workload, v.Namespace, number(v.Critical), number(v.High), number(v.Medium), number(v.Low), clock(v.Scanned.Time)}[col]).Style(single)
		if col == 3 && v.Critical > 0 {
			t.Style(warning)
		}
	}).Select(chosen).OnActivate(open).RowLabel(func(v client.Flaws) string { return cmp.Or(v.Image, v.Name) }).Label("Vulnerabilities").Style(s.Grow(1))
	ui.DialogFor(opened, func(v *client.Flaws, panel ui.Element) {
		panel.Label("Vulnerabilities of an image").Style(s.Width(860), s.MaxWidth(860))
		type flaw struct {
			client.Flaw
			at int // one can be there twice, in two packages
		}
		all := load(k.a, 0, func(ctx context.Context, c *client.Client) (out []flaw, err error) {
			flaws, err := c.ImageFlaws(ctx, k.id, v.Namespace, v.Name)
			for i, f := range flaws {
				out = append(out, flaw{f, i})
			}
			return out, err
		})
		ui.Text(cmp.Or(v.Image, v.Workload)).Style(title, single)
		all.shows("None are known.")
		ui.Table(all.list, func(f flaw) int { return f.at }, []ui.TableColumn{{Title: "Name", Width: 130}, {Title: "How bad", Width: 80}, {Title: "Package", Width: 130}, {Title: "Has", Width: 110}, {Title: "Mended in", Width: 110}, {Title: "About", MinWidth: 160}}, func(f flaw, col int) {
			t := ui.Text([...]string{f.ID, words(strings.ToLower(f.Severity)), f.Package, f.Installed, cmp.Or(f.Fixed, "not yet"), f.Title}[col]).Style(single).Tooltip(f.Title)
			if col == 1 && f.Severity == "CRITICAL" {
				t.Style(warning)
			}
		}).RowLabel(func(f flaw) string { return f.ID }).Label("Known ones").Style(s.Width(s.Fill), s.Height(380))
		ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(func() { opened.Set(nil) }) })
	})
}

// share is a bar with what is used of a whole.
func share(label string, used, total float64, text string) {
	part := 0.0
	if total > 0 {
		part = min(1, used/total)
	}
	ui.Column().Style(s.Grow(1), s.Basis(0), s.Gap(3), s.Align(s.Stretch)).Children(func() {
		ui.Text(text).Style(single)
		ui.Meter(part, 0, 1, &ui.MeterLevels{Warning: 0.8, Critical: 0.95}).Label(label).Style(s.Width(s.Fill))
	})
}

func cores(n float64) string { return strconv.FormatFloat(math.Round(n*100)/100, 'f', -1, 64) }

// use shows what the nodes and the busiest pods use now.
func (k *kubeView) use() {
	nodes := load(k.a, objectsEvery, func(ctx context.Context, c *client.Client) ([]client.NodeUse, error) { return c.NodesUse(ctx, k.id) })
	type busy struct{ cpu, memory []client.PodUse }
	pods := just(k.a, time.Minute, func(ctx context.Context, c *client.Client) (busy, error) {
		cpu, memory, err := c.BusiestPods(ctx, k.id)
		return busy{cpu, memory}, err
	})
	choosing := ui.NewSignal(false)
	ui.Row().Style(bar).Children(func() {
		ui.Text("What the cluster uses now.").Style(muted, push)
		ui.Button("Source of the numbers").OnClick(func() { choosing.Set(true) })
		ui.Button("Refresh").OnClick(func() {
			nodes.again()
			pods.again()
		})
	})
	ui.ScrollView().Style(s.Grow(1), s.Padding(0, 12, 24), s.Gap(6), s.Align(s.Stretch)).Children(func() {
		ui.Text("Nodes").Style(section)
		nodes.shows("No node tells what it uses.")
		ui.DynamicOn(func() string { return fmt.Sprint(nodes.list.Get()) }, func(string) {
			for _, n := range nodes.list.Peek() {
				ui.Row().Style(s.Gap(16), s.Width(s.Fill), s.Align(s.Center), s.Padding(4, 0)).Children(func() {
					ui.Text(n.Name).Style(s.Width(170), single)
					share("Processors of "+n.Name, n.CPU, n.CPUTotal, cores(n.CPU/1000)+" of "+cores(n.CPUTotal/1000)+" processors")
					share("Memory of "+n.Name, n.Memory, n.MemoryTotal, size(n.Memory)+" of "+size(n.MemoryTotal)+" memory")
				})
			}
		})
		pods.failed()
		ui.DynamicOn(func() string { return fmt.Sprint(pods.list.Get()) }, func(string) {
			if len(pods.list.Peek()) == 0 {
				return
			}
			v := pods.list.Peek()[0]
			for _, part := range []struct {
				title string
				pods  []client.PodUse
				text  func(float64) string
			}{{"Pods that use the most processors", v.cpu, cores}, {"Pods that use the most memory", v.memory, size}} {
				ui.Text(part.title).Style(section)
				rows := [][]string{}
				for _, p := range part.pods {
					rows = append(rows, []string{p.Pod, p.Namespace, part.text(p.Value)})
				}
				small([]string{"Pod", "Namespace", "Uses"}, rows, func(i int) {
					k.open(client.KubeRef{Kind: "pod", Namespace: part.pods[i].Namespace, Name: part.pods[i].Pod})
				})
			}
		})
	})
	k.choosing(choosing, func() {
		nodes.again()
		pods.again()
	})
}

// choosing is the dialog that sets which Prometheus gives the numbers.
func (k *kubeView) choosing(opened *ui.Signal[bool], done func()) {
	ui.Dialog(opened, func(panel ui.Element) {
		panel.Label("Source of the numbers").Style(s.Width(520))
		type both struct {
			now  client.Source
			have []client.KubeService
		}
		l := just(k.a, 0, func(ctx context.Context, c *client.Client) (v both, err error) {
			v.now, v.have, err = c.MetricSource(ctx, k.id)
			return v, err
		})
		ui.Text("Source of the numbers").Style(title)
		ui.Text("Prometheus measures what pods use over time.").Style(muted)
		l.failed()
		ui.DynamicOn(func() bool { return len(l.list.Get()) > 0 }, func(there bool) {
			if !there {
				ui.Row().Style(buttons).Children(func() { ui.Button("Cancel").OnClick(func() { opened.Set(false) }) })
				return
			}
			v := l.list.Peek()[0]
			modes := []string{"auto", "service", "external"}
			mode := ui.NewSignal(max(0, slices.Index(modes, v.now.Mode)))
			services := map[string]client.KubeService{}
			var names []string
			add := func(n client.KubeService) string {
				name := fmt.Sprintf("%s/%s, port %d", n.Namespace, n.Name, n.Port)
				if _, known := services[name]; !known {
					services[name], names = n, append(names, name)
				}
				return name
			}
			service := ui.NewSignal("")
			if v.now.Mode == "service" {
				service.Set(add(client.KubeService{Namespace: v.now.Namespace, Name: v.now.Name, Port: v.now.Port}))
			}
			for _, n := range v.have {
				add(n)
			}
			address, token, ca, filter, insecure := ui.NewSignal(v.now.Address), ui.NewSignal(""), ui.NewSignal(v.now.CA), ui.NewSignal(v.now.Filter), ui.NewSignal(v.now.Insecure)
			said, good := ui.NewSignal(""), ui.NewSignal(false)
			what := func() client.Source {
				out := client.Source{Mode: modes[mode.Peek()], Filter: strings.TrimSpace(filter.Peek())}
				switch out.Mode {
				case "service":
					n := services[service.Peek()]
					out.Namespace, out.Name, out.Port = n.Namespace, n.Name, n.Port
				case "external":
					out.Address, out.Token, out.CA, out.Insecure = strings.TrimSpace(address.Peek()), token.Peek(), ca.Peek(), insecure.Peek()
				}
				return out
			}
			ui.Segmented(mode, "Look for one", "A service", "Another address")
			ui.DynamicOn(mode.Get, func(m int) {
				switch modes[m] {
				case "auto":
					ui.Text("ProxCenter takes the Prometheus it finds in the cluster.")
				case "service":
					ui.Field("Service of the cluster", func() { oneOf(service, func() []string { return names }, itself) })
				case "external":
					ui.Field("Address", func() { ui.TextInput(address).Placeholder("https://prometheus.example.com") })
					hint := "Only if it asks for one."
					if v.now.HasToken {
						hint = "Leave it empty to keep the one that is set."
					}
					ui.Field("Token", func() { ui.TextInput(token).Password(true).Placeholder("") }).Description(hint)
					ui.Field("Its certificate authority", func() {
						ui.TextArea(ca).Placeholder("-----BEGIN CERTIFICATE-----").Style(mono, s.Height(64), s.Width(s.Fill))
					})
					ui.Checkbox(insecure, "Do not check its certificate")
				}
			})
			ui.Field("Filter", func() { ui.TextInput(filter).Placeholder(`cluster="lab"`) }).Description("Only for a Prometheus that measures several clusters.")
			ui.DynamicOn(func() [2]string { return [2]string{said.Get(), fmt.Sprint(good.Get())} }, func(v [2]string) {
				if v[0] != "" {
					t := ui.Text(v[0])
					if v[1] != "true" {
						t.Style(warning)
					}
				}
			})
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Cancel").OnClick(func() { opened.Set(false) })
				ui.Button("Try it").OnClick(func() {
					c, s := k.a.client, what()
					n := 0
					k.a.work(func(ctx context.Context) (err error) { n, err = c.TrySource(ctx, k.id, s); return err }, func(err error) {
						if client.SignedOut(err) {
							k.a.leave(sessionOver)
							return
						}
						good.Set(err == nil)
						if err != nil {
							said.Set(err.Error())
						} else {
							said.Set(fmt.Sprintf("It works. It measures %d containers.", n))
						}
					})
				})
				ui.PrimaryButton("Save").OnClick(func() {
					s := what()
					opened.Set(false)
					k.do("The source is saved", func(ctx context.Context, c *client.Client) error { return c.SaveSource(ctx, k.id, s) }, done)
				})
			})
		})
	})
}

// lineColors tell lines apart, also for the color-blind. More than these do not
// fit in one chart.
var lineColors = []s.Color{s.LightDark(s.Hex("#257de0"), s.Hex("#338ced")), s.LightDark(s.Hex("#f47230"), s.Hex("#e76624")), s.LightDark(s.Hex("#00b894"), s.Hex("#00a888"))}

// history shows what a pod or a workload used.
func (k *kubeView) history(r client.KubeRef) {
	periods := []string{"1h", "6h", "24h", "7d"}
	period := ui.NewSignal(1)
	ui.Row().Style(bar).Children(func() { ui.Segmented(period, "One hour", "6 hours", "One day", "7 days") })
	ui.DynamicOn(period.Get, func(p int) {
		l := just(k.a, time.Minute, func(ctx context.Context, c *client.Client) (client.Use, error) { return c.UsageOf(ctx, r, periods[p]) })
		l.failed()
		ui.ScrollView().Style(s.Grow(1), s.Padding(0, 12, 24), s.Gap(8), s.Align(s.Stretch)).Children(func() {
			ui.DynamicOn(func() *client.Use {
				for _, v := range l.list.Get() {
					return &v
				}
				return nil
			}, func(v *client.Use) {
				if v == nil {
					return
				}
				if v.Restarts > 0 || v.Killed > 0 {
					ui.Text(fmt.Sprintf("In this time its containers started again %s, and %s because they used too much memory.", many(v.Restarts, "time"), many(v.Killed, "time")))
				}
				plot("Processors", v.CPU, 1, "")
				unit, name := float64(1<<20), " MB"
				if most(v.Memory) >= 2<<30 {
					unit, name = 1<<30, " GB"
				}
				plot("Memory", v.Memory, unit, name)
			})
		})
	})
}

func most(lines []client.Line) (out float64) {
	for _, l := range lines {
		for _, p := range l.Points {
			if p[1] != nil {
				out = max(out, *p[1])
			}
		}
	}
	return out
}

// plot draws lines over time, in a unit.
func plot(name string, lines []client.Line, unit float64, unitName string) {
	text := func(v float64) string { return cores(v) + unitName }
	ui.Text(name).Style(section)
	more := len(lines) - len(lineColors)
	lines = lines[:min(len(lines), len(lineColors))]
	var times []time.Time
	var xs []float32
	ys := make([][]float64, len(lines))
	for i, l := range lines {
		for j, p := range l.Points {
			if i == 0 && p[0] != nil {
				times = append(times, time.Unix(int64(*p[0]), 0))
			}
			v := math.NaN()
			if p[1] != nil {
				v = *p[1] / unit
			}
			if j < len(times) {
				ys[i] = append(ys[i], v)
			}
		}
	}
	if len(times) < 2 {
		ui.Text("Nothing was measured in this time.").Style(muted)
		return
	}
	x, y := chart.NewTime(times[0], times[len(times)-1]), chart.NewLinear(0, cmp.Or(most(lines)/unit, 1)).Nice(4)
	y.Format = text
	for _, t := range times {
		xs = append(xs, x.At(t))
	}
	ticks := y.Ticks(4)
	if len(lines) > 1 {
		ui.Row().Style(s.Gap(16)).Children(func() {
			for i, l := range lines {
				ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
					ui.Box().Style(s.Width(12), s.Height(3), s.Radius(2), s.Background(lineColors[i]))
					ui.Text(l.Name)
				})
			}
			if more > 0 {
				ui.Text(fmt.Sprintf("%d more are not shown", more)).Style(muted)
			}
		})
	}
	chosen := ui.NewSignal(-1)
	describe := func(i int) string {
		out := times[i].Local().Format("Jan 2, 15:04")
		for j, l := range lines {
			if i < len(ys[j]) && !math.IsNaN(ys[j][i]) {
				label := ""
				if len(lines) > 1 {
					label = l.Name + " "
				}
				out += "   " + label + text(ys[j][i])
			}
		}
		return out
	}
	label := func(side chart.Side, tick chart.Tick) {
		ui.Text(tick.Label).Style(s.NoWrap(true), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
	}
	chart.Plot(chart.Axes{Left: ticks, Bottom: x.Ticks(6), Label: label, Gap: 6}, func(area ui.Element) {
		area.Draw(func(p *ui.Painter, r ui.Rect) {
			for _, tick := range ticks {
				at := chart.Y(r, tick.At)
				p.Line(r.X, at, r.X+r.W, at, 1, p.Theme().Border)
			}
			for i := range lines {
				var path []float32
				for _, v := range ys[i] {
					path = append(path, y.At(v))
				}
				p.StrokePath(chart.Line(r, xs[:len(path)], path, chart.CurveLinear), 2, lineColors[i])
			}
		})
		chart.Select(area, chart.Selection{Index: chosen, Xs: func() []float32 { return xs }, Label: name, Describe: describe})
		ui.Dynamic(func() {
			i := chosen.Get()
			if i < 0 {
				return
			}
			chart.RuleX(xs[i], 1).Style(s.Background(s.Palette.TextMuted))
			side := s.Start
			if xs[i] > 0.6 {
				side = s.End
			}
			chart.Anchor(xs[i], 1, side, s.Start, func() {
				ui.Text(describe(i)).Style(s.NoWrap(true), s.Padding(3, 8), s.Radius(6), s.Background(s.Palette.Surface))
			})
		})
	}).Label(name).Style(s.Height(170), s.Width(s.Fill))
}

var specials = map[string]string{"idle": "Reserved by nothing", "unmounted": "Volumes nobody uses", "unallocated": "Belongs to nothing"}

func kubeMoney(v float64, currency string) string {
	return strings.TrimSpace(strconv.FormatFloat(v, 'f', 2, 64) + " " + currency)
}

func (k *kubeView) costs() {
	windows, bys := []string{"24h", "7d", "30d"}, []string{"namespace", "controller", "node"}
	window, by := ui.NewSignal(1), ui.NewSignal(0)
	pricing := ui.NewSignal(false)
	again := func() {}
	ui.Row().Style(bar).Children(func() {
		ui.Segmented(window, "One day", "7 days", "30 days")
		ui.Segmented(by, "Namespaces", "Workloads", "Nodes")
		ui.Box().Style(push)
		ui.Button("Prices").OnClick(func() { pricing.Set(true) })
		ui.Button("Refresh").OnClick(func() { again() })
	})
	ui.DynamicOn(func() [2]int { return [2]int{window.Get(), by.Get()} }, func(at [2]int) {
		l := just(k.a, 0, func(ctx context.Context, c *client.Client) (client.KubeCosts, error) {
			return c.KubeCosts(ctx, k.id, windows[at[0]], bys[at[1]])
		})
		again = l.again
		l.failed()
		ui.DynamicOn(func() [2]string {
			v := l.now()
			switch {
			case len(l.list.Get()) == 0:
				return [2]string{}
			case v.Missing:
				return [2]string{"OpenCost, which works out the costs, is not in this cluster."}
			case len(v.Rows) == 0:
				return [2]string{"Nothing was measured in this time."}
			}
			by := map[string]string{"default": "These are built-in prices of OpenCost, not yours. Set your own under “Prices”.", "custom": "The prices are those set in the cluster.", "proxcenter": "The prices are those set here."}
			return [2]string{by[v.Pricing.Source], "Together " + kubeMoney(v.Total, v.Pricing.Currency)}
		}, func(text [2]string) {
			if text[1] != "" {
				ui.Text(text[1]).Style(big, s.Padding(4, 12, 0))
			}
			if text[0] != "" {
				ui.Text(text[0]).Style(muted, s.Padding(2, 12, 8))
			}
		})
		rows := ui.NewMemoFunc(func() []client.KubeCost { return l.now().Rows }, nil)
		ui.Table(rows, func(v client.KubeCost) string { return v.Special + v.Kind + "/" + v.Namespace + "/" + v.Name }, []ui.TableColumn{{Title: "Name", MinWidth: 160}, {Title: "Processors", Width: 105, Align: s.End}, {Title: "Memory", Width: 90, Align: s.End}, {Title: "Storage", Width: 90, Align: s.End}, {Title: "Network", Width: 90, Align: s.End}, {Title: "Together", Width: 100, Align: s.End}, {Title: "Uses of it", Width: 90, Align: s.End}}, func(v client.KubeCost, col int) {
			name, uses := cmp.Or(specials[v.Special], v.Name), "–"
			if v.Namespace != "" && v.Namespace != v.Name {
				name += " in " + v.Namespace
			}
			if v.Use != nil {
				uses = fmt.Sprintf("%.0f %%", 100**v.Use)
			}
			ui.Text([...]string{name, kubeMoney(v.CPU, ""), kubeMoney(v.Memory, ""), kubeMoney(v.Volumes, ""), kubeMoney(v.Network, ""), kubeMoney(v.Total, ""), uses}[col]).Style(single)
		}).RowLabel(func(v client.KubeCost) string { return v.Name }).Label("Costs").Style(s.Grow(1))
	})
	k.pricing(pricing, func() { again() })
}

func kubePrice(text string) (float64, bool) {
	n, err := strconv.ParseFloat(strings.Replace(strings.TrimSpace(text), ",", ".", 1), 64)
	return n, err == nil && n >= 0 && n <= 1e6
}

// pricing is the dialog with the prices of a cluster.
func (k *kubeView) pricing(opened *ui.Signal[bool], done func()) {
	ui.Dialog(opened, func(panel ui.Element) {
		panel.Label("Prices").Style(s.Width(460))
		l := just(k.a, 0, func(ctx context.Context, c *client.Client) (*client.KubePrices, error) {
			return c.KubePrices(ctx, k.id)
		})
		ui.Text("Prices").Style(title)
		l.failed()
		ui.DynamicOn(func() bool { return len(l.list.Get()) > 0 }, func(there bool) {
			if !there {
				return
			}
			was := l.list.Peek()[0]
			now := client.KubePrices{Currency: client.KubeCurrencies[0]}
			text := func(v float64) string { return "" }
			if was != nil {
				now, text = *was, func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
			}
			currency, cpu, memory, disk := ui.NewSignal(now.Currency), ui.NewSignal(text(now.CPU)), ui.NewSignal(text(now.Memory)), ui.NewSignal(text(now.Storage))
			read := func(get func(*ui.Signal[string]) string) (client.KubePrices, bool) {
				c, a := kubePrice(get(cpu))
				m, b := kubePrice(get(memory))
				d, e := kubePrice(cmp.Or(strings.TrimSpace(get(disk)), "0"))
				return client.KubePrices{Currency: get(currency), CPU: c, Memory: m, Storage: d}, a && b && e && c+m > 0
			}
			ui.Field("Currency", func() { ui.Select(currency, client.KubeCurrencies).Style(s.Width(120)) })
			ui.Field("One processor for an hour", func() { ui.TextInput(cpu).Placeholder("0.02").Focus() })
			ui.Field("A gigabyte of memory for an hour", func() { ui.TextInput(memory).Placeholder("0.003") })
			ui.Field("A gigabyte of storage for an hour", func() { ui.TextInput(disk).Placeholder("0.0001") })
			ui.Row().Style(buttons).Children(func() {
				if was != nil {
					ui.Button("Take them away").OnClick(func() {
						opened.Set(false)
						k.do("OpenCost uses its own prices again", func(ctx context.Context, c *client.Client) error { return c.SetKubePrices(ctx, k.id, nil) }, done)
					})
					ui.Box().Style(push)
				}
				ui.Button("Cancel").OnClick(func() { opened.Set(false) })
				ui.PrimaryButton("Save").Disabled(func() bool { _, ok := read((*ui.Signal[string]).Get); return !ok }).OnClick(func() {
					p, ok := read((*ui.Signal[string]).Peek)
					if !ok {
						return
					}
					opened.Set(false)
					k.do("The prices are saved", func(ctx context.Context, c *client.Client) error { return c.SetKubePrices(ctx, k.id, &p) }, done)
				})
			})
		})
	})
}
