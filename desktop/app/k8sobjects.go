package app

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/editor"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

const objectsEvery = 20 * time.Second

// kubeKind is a kind of object as its list shows it.
type kubeKind struct {
	many, one string
	whole     bool // it is in no namespace
	columns   []kubeColumn
}

type kubeColumn struct {
	ui.TableColumn
	text func(client.KubeObject) string
}

// col is a column with a value of the summary.
func col(title string, width float32, key string) kubeColumn {
	return kubeColumn{ui.TableColumn{Title: title, Width: width}, func(o client.KubeObject) string { return o.Summary[key] }}
}

// wide is such a column that takes the room that is left.
func broad(title string, least float32, key string) kubeColumn {
	c := col(title, 0, key)
	c.MinWidth = least
	return c
}

func (c kubeColumn) as(f func(map[string]string) string) kubeColumn {
	c.text = func(o client.KubeObject) string { return f(o.Summary) }
	return c
}

func kubeYes(v string) string { return map[string]string{"true": "yes", "false": "no"}[v] }

var kubeKinds = map[string]kubeKind{
	"deployment":  {"Deployments", "deployment", false, []kubeColumn{col("Ready", 80, "ready"), col("Up to date", 90, "upToDate"), col("Available", 90, "available")}},
	"statefulset": {"Stateful sets", "stateful set", false, []kubeColumn{col("Ready", 80, "ready")}},
	"daemonset":   {"Daemon sets", "daemon set", false, []kubeColumn{col("Ready", 80, "ready")}},
	"replicaset":  {"Replica sets", "replica set", false, []kubeColumn{col("Ready", 80, "ready"), broad("Belongs to", 120, "owner")}},
	"job":         {"Jobs", "job", false, []kubeColumn{col("Completed", 90, "completions"), col("State", 110, "status")}},
	"cronjob": {"Cron jobs", "cron job", false, []kubeColumn{col("Schedule", 120, "schedule"), col("Paused", 70, "suspend").as(func(v map[string]string) string { return cmp.Or(kubeYes(v["suspend"]), v["suspend"]) }),
		col("Last start", 140, "lastSchedule").as(func(v map[string]string) string { return stamp(v["lastSchedule"]) })}},
	"hpa":           {"Autoscalers", "autoscaler", false, []kubeColumn{broad("Scales", 130, "target"), col("Pods", 60, "replicas"), col("From, to", 90, "").as(func(v map[string]string) string { return v["minReplicas"] + ", " + v["maxReplicas"] }), broad("By", 120, "metrics")}},
	"pod":           {"Pods", "pod", false, []kubeColumn{col("State", 130, "").as(func(v map[string]string) string { return cmp.Or(v["reason"], v["phase"]) }), col("Ready", 60, "ready"), col("Restarts", 75, "restarts"), col("Node", 110, "node"), col("Address", 105, "podIP")}},
	"service":       {"Services", "service", false, []kubeColumn{col("Kind", 110, "type"), col("Address", 120, "clusterIP"), broad("Ports", 120, "ports")}},
	"ingress":       {"Ingresses", "ingress", false, []kubeColumn{broad("Hosts", 200, "hosts")}},
	"networkpolicy": {"Network rules", "network rule", false, nil},
	"configmap":     {"Config maps", "config map", false, []kubeColumn{broad("Keys", 80, "keys")}},
	"secret":        {"Secrets", "secret", false, []kubeColumn{broad("Kind", 180, "type"), broad("Keys", 80, "keys")}},
	"pvc":           {"Volume claims", "volume claim", false, []kubeColumn{col("State", 90, "status"), col("Size", 80, "capacity"), broad("Class", 110, "storageClass")}},
	"pv":            {"Volumes", "volume", true, []kubeColumn{col("State", 90, "status"), col("Size", 80, "capacity"), broad("Class", 110, "storageClass"), broad("Driver", 130, "driver")}},
	"storageclass": {"Storage classes", "storage class", true, []kubeColumn{broad("Driver", 170, "provisioner"), col("When unused", 110, "reclaimPolicy"), col("Can grow", 80, "").as(func(v map[string]string) string {
		return cmp.Or(kubeYes(v["allowVolumeExpansion"]), v["allowVolumeExpansion"])
	}),
		col("Default", 75, "").as(func(v map[string]string) string { return cmp.Or(kubeYes(v["default"]), v["default"]) })}},
	"node": {"Nodes", "node", true, []kubeColumn{col("State", 150, "").as(nodeState), col("Role", 105, "roles"), col("Address", 95, "internalIP"), col("Processors", 95, "cpuSize"), col("Memory", 70, "").as(func(v map[string]string) string { return bytesOf(v["memSize"]) }), col("Version", 110, "version")}},
}

func nodeState(v map[string]string) string {
	state := "Ready"
	if v["ready"] != "True" {
		state = "Not ready"
	}
	if v["unschedulable"] == "true" {
		state += ", no new pods"
	}
	if v["pressure"] != "" {
		state += ", " + v["pressure"]
	}
	return state
}

func bytesOf(text string) string {
	n, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return ""
	}
	return size(n)
}

// stamp writes a time of the cluster in the zone of the user.
func stamp(text string) string {
	t, _ := time.Parse(time.RFC3339, text)
	return clock(t)
}

// age is how long something is there.
func age(m client.Moment) string {
	if m.IsZero() {
		return "–"
	}
	return since(time.Since(m.Time).Seconds())
}

// objects lists the objects of some kinds, one kind at a time.
func (k *kubeView) objects(kinds ...string) {
	kind, search := ui.NewSignal(kinds[0]), ui.NewSignal("")
	type choice struct {
		kind, namespace string
		changed         int
	}
	ui.DynamicOn(func() choice { return choice{kind.Get(), k.namespace.Get(), k.changed.Get()} }, func(at choice) {
		k.list(at.kind, at.namespace, search, func() {
			if len(kinds) > 1 {
				ui.SelectNamed(kind, kinds, func(v string) string { return kubeKinds[v].many }).Label("Kind")
			}
		})
	})
}

// list shows the objects of one kind. head adds to the start of its row.
func (k *kubeView) list(kind, namespace string, search *ui.Signal[string], head func()) {
	a, is := k.a, kubeKinds[kind]
	if is.whole {
		namespace = ""
	}
	more, c := ui.NewSignal(false), ui.Current()
	l := load(a, objectsEvery, func(ctx context.Context, on *client.Client) ([]client.KubeObject, error) {
		all, cut, err := on.Objects(ctx, k.id, kind, namespace)
		c.Post(func() { more.Set(cut) })
		return all, err
	})
	key := func(o client.KubeObject) string { return o.Namespace + "/" + o.Name }
	ref := func(o client.KubeObject) client.KubeRef {
		return client.KubeRef{Cluster: k.id, Kind: kind, Namespace: o.Namespace, Name: o.Name}
	}
	shown := ui.NewMemoFunc(func() []client.KubeObject {
		words := search.Get()
		return slices.DeleteFunc(slices.Clone(l.list.Get()), func(o client.KubeObject) bool {
			texts := []string{o.Name, o.Namespace}
			for _, col := range is.columns {
				texts = append(texts, col.text(o))
			}
			return !has(words, texts...)
		})
	}, nil)
	chosen := ui.NewSignal("")
	current := ui.NewMemoFunc(func() *client.KubeObject { return pick(shown.Get(), key, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		head()
		ui.Button("Details").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			if o := current.Peek(); o != nil {
				k.open(ref(*o))
			}
		})
		k.work(kind, func() *client.KubeObject { return current.Get() }, l.again)
		ui.Box().Style(push)
		ui.SearchField(search).Label("Search these").Style(s.Width(170))
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Show(more, func() {
		ui.Text("There are more than fit here. Choose a namespace to see the rest.").Style(warning, s.Padding(4, 12))
	})
	l.shows("No " + strings.ToLower(is.many) + " here.")
	columns := []ui.TableColumn{{Title: "Name", MinWidth: 150}}
	first := 1
	if !is.whole {
		columns = append(columns, ui.TableColumn{Title: "Namespace", Width: 120})
		first = 2
	}
	for _, col := range is.columns {
		columns = append(columns, col.TableColumn)
	}
	columns = append(columns, ui.TableColumn{Title: "Age", Width: 70})
	ui.Table(shown, key, columns, func(o client.KubeObject, at int) {
		text := o.Name
		switch {
		case at == len(columns)-1:
			text = age(o.Created)
		case at == 1 && !is.whole:
			text = o.Namespace
		case at > 0:
			text = is.columns[at-first].text(o)
		}
		t := ui.Text(text).Style(single)
		if at == first && kind == "pod" && (o.Summary["reason"] != "" || o.Summary["phase"] == "Failed") || at == first && kind == "node" && o.Summary["ready"] != "True" {
			t.Style(warning)
		}
	}).Select(chosen).OnActivate(func(o client.KubeObject) { k.open(ref(o)) }).RowLabel(func(o client.KubeObject) string { return o.Name }).Label(is.many).Style(s.Grow(1))
}

// work adds the buttons for what can be done with an object of a kind.
func (k *kubeView) work(kind string, current func() *client.KubeObject, again func()) {
	q := questions()
	none := func() bool { return current() == nil }
	with := func(f func(client.KubeObject, client.KubeRef)) func() {
		return func() {
			if o := ui.Untrack(current); o != nil {
				f(*o, client.KubeRef{Cluster: k.id, Kind: kind, Namespace: o.Namespace, Name: o.Name})
			}
		}
	}
	button := func(label string, f func(client.KubeObject, client.KubeRef)) ui.Element {
		return ui.Button(label).Disabled(none).OnClick(with(f))
	}
	switch kind {
	case "deployment", "statefulset", "daemonset":
		button("Restart", func(o client.KubeObject, r client.KubeRef) {
			q.ask("Restart “"+o.Name+"”?", "Every pod is replaced, one after the other. What a pod keeps only in its own files is lost.", func() {
				k.do("“"+o.Name+"” restarts", func(ctx context.Context, c *client.Client) error { return c.Restart(ctx, r) }, again)
			})
		})
		if kind != "daemonset" {
			scaled := ui.NewSignal(client.KubeRef{})
			now := ""
			button("Scale", func(o client.KubeObject, r client.KubeRef) {
				_, now, _ = strings.Cut(o.Summary["ready"], "/")
				scaled.Set(r)
			})
			ui.DialogFor(scaled, func(r client.KubeRef, panel ui.Element) {
				panel.Label("Scale").Style(s.Width(380))
				pods := ui.NewSignal(now)
				number := func(text string) (int, bool) {
					n, err := strconv.Atoi(strings.TrimSpace(text))
					return n, err == nil && n >= 0 && n <= 1000
				}
				set := func() {
					n, ok := number(pods.Peek())
					if !ok {
						return
					}
					scaled.Set(client.KubeRef{})
					k.do("“"+r.Name+"” gets "+many(n, "pod"), func(ctx context.Context, c *client.Client) error { return c.Scale(ctx, r, n) }, again)
				}
				ui.Text("Scale “" + r.Name + "”").Style(title)
				ui.Field("How many pods", func() { ui.TextInput(pods).OnSubmit(set).Focus() }).Description("From 0 to 1000. An autoscaler can change it again.")
				ui.Show(func() bool { n, ok := number(pods.Get()); return ok && n == 0 }, func() {
					ui.Text("With no pods it stops working until you scale it up again.").Style(warning)
				})
				ui.Row().Style(buttons).Children(func() {
					ui.Button("Cancel").OnClick(func() { scaled.Set(client.KubeRef{}) })
					ui.PrimaryButton("Set it").Disabled(func() bool { _, ok := number(pods.Get()); return !ok }).OnClick(set)
				})
			})
		}
	case "pod":
		if k.opened.Peek().Name == "" { // its page has a tab for it
			button("Log", func(_ client.KubeObject, r client.KubeRef) {
				k.tab = "Log"
				k.open(r)
			})
		}
		button("Terminal", func(o client.KubeObject, r client.KubeRef) {
			k.terminal(r, strings.Split(o.Summary["containers"], ","))
		})
		button("Delete the pod", func(o client.KubeObject, r client.KubeRef) {
			q.ask("Delete the pod “"+o.Name+"”?", "What it keeps only in its own files is lost. A workload starts a new pod in its place. A pod that belongs to nothing is gone for good.", func() {
				k.do("“"+o.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeletePod(ctx, r) }, again)
			})
		})
	case "node":
		ui.Button(func() string {
			if o := current(); o != nil && o.Summary["unschedulable"] == "true" {
				return "Allow new pods"
			}
			return "Keep new pods off"
		}).Disabled(none).OnClick(with(func(o client.KubeObject, _ client.KubeRef) {
			off := o.Summary["unschedulable"] != "true"
			done := o.Name + " takes new pods again"
			if off {
				done = o.Name + " takes no new pods"
			}
			k.do(done, func(ctx context.Context, c *client.Client) error { return c.Cordon(ctx, k.id, o.Name, off) }, again)
		}))
		emptied := ui.NewSignal("")
		button("Empty the node", func(o client.KubeObject, _ client.KubeRef) { emptied.Set(o.Name) })
		k.emptying(emptied, again)
	}
}

func many(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return itoa(n) + " " + what + "s"
}

func podNames(all []client.PodName) string {
	names := make([]string, 0, len(all))
	for _, p := range all[:min(len(all), 8)] {
		names = append(names, p.Namespace+"/"+p.Name)
	}
	if n := len(all) - len(names); n > 0 {
		names = append(names, fmt.Sprintf("and %d more", n))
	}
	return strings.Join(names, ", ")
}

// emptying is the dialog that moves the pods off a node. It first shows which.
func (k *kubeView) emptying(opened *ui.Signal[string], again func()) {
	ui.DialogFor(opened, func(node string, panel ui.Element) {
		panel.Label("Empty the node").Style(s.Width(560))
		a := k.a
		force, busy, problem, open := ui.NewSignal(false), ui.NewSignal(false), ui.NewSignal(""), true
		plan := ui.NewSignal[*client.Drained](nil)
		began := ui.NewSignal(false)
		ui.OnCleanup(func() { open = false })
		ask := func(try bool) {
			if busy.Peek() {
				return
			}
			busy.Set(true)
			c, hard := a.client, force.Peek()
			var d client.Drained
			a.work(func(ctx context.Context) (err error) { d, err = c.Drain(ctx, k.id, node, hard, try); return err }, func(err error) {
				if !try {
					again()
				}
				if client.SignedOut(err) {
					a.leave(sessionOver)
					return
				}
				if !open {
					return
				}
				busy.Set(false)
				problem.Set("")
				if err != nil {
					problem.Set(err.Error())
					return
				}
				if !try {
					began.Set(true)
				}
				plan.Set(&d)
			})
		}
		ui.Watch(force.Get, func(bool, bool) { ask(true) })
		ui.Text("Empty “" + node + "”").Style(title)
		ui.Text("The node takes no new pods, and its pods move to other nodes. It stays so until you allow new pods again.")
		ui.DynamicOn(plan.Get, func(d *client.Drained) {
			if d == nil {
				return
			}
			told := func(many []client.PodName, text string, style s.Attr) {
				if len(many) > 0 {
					ui.Text(text + " " + podNames(many) + ".").Style(style)
				}
			}
			if began.Peek() {
				if d.Done {
					ui.Text("The node is empty.")
				} else {
					told(d.Remaining, "Still there:", s.Of())
				}
				told(d.Blocked, "A rule about how many must run holds these back for now:", muted)
				told(d.Failed, "The cluster refused to move these:", warning)
			} else if told(d.Remaining, "These move:", s.Of()); len(d.Remaining) == 0 {
				ui.Text("No pod has to move.")
			}
			told(d.Volumes, "These stay, because they would lose files they keep on the node:", warning)
			told(d.Alone, "These stay, because nothing would start them again:", warning)
		})
		ui.Show(func() bool { d := plan.Get(); return force.Get() || d != nil && len(d.Volumes)+len(d.Alone) > 0 }, func() {
			ui.Checkbox(force, "Take these off too, and lose what they keep")
		})
		ui.Show(func() bool { return problem.Get() != "" }, func() { ui.Text(problem).Style(warning) })
		ui.Row().Style(buttons).Children(func() {
			ui.Show(busy, func() { ui.Spinner() })
			ui.Button("Close").OnClick(func() { opened.Set("") })
			ui.PrimaryButton(func() string {
				if began.Get() {
					return "Go on emptying it"
				}
				return "Empty it"
			}).Disabled(func() bool { d := plan.Get(); return busy.Get() || d == nil || began.Get() && d.Done }).OnClick(func() { ask(false) })
		})
	})
}

// terminal opens a terminal in a container of a pod, after it asked which.
func (k *kubeView) terminal(r client.KubeRef, containers []string) {
	a := k.a
	open := func(container string) {
		c := a.client
		var shell *client.Shell
		a.work(func(ctx context.Context) (err error) {
			shell, err = c.OpenPodShell(ctx, r.Cluster, r.Namespace, r.Name, container)
			return err
		}, func(err error) {
			if err == nil && a.client == c && a.stage.Peek() == Main {
				err = a.host.OpenShell(r.Name+", "+container, shell)
			} else if shell != nil {
				go func() { _ = shell.Close() }()
			}
			if err != nil {
				a.notify(r.Name + ": " + err.Error())
			}
		})
	}
	if len(containers) == 1 {
		open(containers[0])
		return
	}
	k.asking.Set(&asked{"Open a terminal in “" + r.Name + "”", containers, open})
}

// asked is a question which container is meant.
type asked struct {
	title string
	names []string
	do    func(string)
}

// containers is the dialog of that question.
func (k *kubeView) containers() {
	ui.DialogFor(k.asking, func(q *asked, panel ui.Element) {
		panel.Label("Container").Style(s.Width(380))
		name := ui.NewSignal(q.names[0])
		ui.Text(q.title).Style(title)
		ui.Field("Container", func() { ui.Select(name, q.names).Style(s.Width(s.Fill)) })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { k.asking.Set(nil) })
			ui.PrimaryButton("Open it").OnClick(func() {
				k.asking.Set(nil)
				q.do(name.Peek())
			})
		})
	})
}

// words writes a name of the code as words: upToDate is Up to date.
func words(code string) string {
	runes := []rune(code)
	var out []rune
	for i, r := range runes {
		if i > 0 && unicode.IsUpper(r) && unicode.IsLower(runes[i-1]) {
			out = append(out, ' ')
			if i+1 < len(runes) && unicode.IsLower(runes[i+1]) {
				r = unicode.ToLower(r)
			}
		}
		if i == 0 {
			r = unicode.ToUpper(r)
		}
		out = append(out, r)
	}
	return string(out)
}

// object shows one object.
func (k *kubeView) object(r client.KubeRef) {
	a := k.a
	l := load(a, objectsEvery, func(ctx context.Context, c *client.Client) ([]*client.KubeDetail, error) {
		d, err := c.Object(ctx, r)
		if err != nil || d == nil {
			return nil, err
		}
		return []*client.KubeDetail{d}, nil
	})
	is := cmp.Or(kubeKinds[r.Kind].one, r.Kind)
	row := func() *client.KubeObject {
		for _, d := range l.list.Get() {
			return &client.KubeObject{Kind: r.Kind, Namespace: r.Namespace, Name: r.Name, Created: d.Created, Summary: d.Summary}
		}
		return nil
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(k.back)
		ui.Text(r.Name).Style(title, single, s.MaxWidth(330))
		ui.Text(strings.TrimSuffix(is+" in "+r.Namespace, " in ")).Style(muted, single, push)
		k.work(r.Kind, row, l.again)
		ui.Button("Refresh").OnClick(l.again)
	})
	names, views := []string{"About", "YAML"}, []func(){func() { k.about(r, l) }, func() { k.yaml(r, l) }}
	add := func(name string, view func()) { names, views = append(names, name), append(views, view) }
	switch r.Kind {
	case "pod":
		add("Log", func() { k.logs(r, l) })
		add("Files", func() { k.files(r, l) })
	case "deployment":
		add("Earlier versions", func() { k.revisions(r, l.again) })
	}
	if slices.Contains([]string{"pod", "deployment", "statefulset", "daemonset", "job", "cronjob"}, r.Kind) {
		add("Use", func() { k.history(r) })
	}
	add("What happened", func() { k.events(r.Namespace, r.Name) })
	tab := ui.NewSignal(max(0, slices.Index(names, k.tab)))
	k.tab = ""
	ui.Tabs(tab, names...).Style(s.Padding(0, 12))
	ui.TabPanels(tab, views...).Style(s.Grow(1), s.Align(s.Stretch))
}

// pairs writes labels in one line.
func pairs[T ~string](m map[string]T) string {
	var out []string
	for key, value := range m {
		out = append(out, key+"="+string(value))
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

var section = s.Of(s.FontWeight(s.Bold), s.Padding(8, 0, 2))

// fact is a label with its value.
func fact(label, value string) {
	if value == "" {
		return
	}
	ui.Row().Style(s.Gap(12), s.Width(s.Fill), s.Align(s.Start)).Children(func() {
		ui.Text(label).Style(muted, s.Width(170), s.Shrink(0))
		ui.Text(value).Style(s.Grow(1), s.Basis(0), s.BreakAll(true)).Selectable()
	})
}

// small is a table that is as high as its rows.
func small(columns []string, rows [][]string, open func(row int)) {
	cells := func(texts []string, style s.Attr) {
		for i := range columns {
			text := ""
			if i < len(texts) {
				text = texts[i]
			}
			ui.Text(text).Style(s.Grow(1), s.Basis(0), s.MinWidth(0), s.Overflow(s.Clip), single, style).Tooltip(text)
		}
	}
	lineStyle := s.Of(s.Gap(12), s.Width(s.Fill), s.Padding(3, 6), s.Radius(4))
	ui.Row().Style(lineStyle).Children(func() { cells(columns, muted) })
	for i, r := range rows {
		one := ui.Row().Style(lineStyle)
		if open != nil {
			one.OnClick(func() { open(i) }).Label(first(r)).Style(s.Hover(s.Background(s.Palette.Surface)))
		}
		one.Children(func() { cells(r, s.Of()) })
	}
}

func (k *kubeView) about(r client.KubeRef, l *loaded[*client.KubeDetail]) {
	l.shows("It is not there any more.")
	ui.ScrollView().Style(s.Grow(1), s.Padding(4, 12, 24), s.Gap(4), s.Align(s.Stretch)).Children(func() {
		// The page is made again only when something in it is new.
		ui.DynamicOn(func() string { raw, _ := json.Marshal(l.list.Get()); return string(raw) }, func(string) {
			if len(l.list.Peek()) == 0 {
				return
			}
			d := l.list.Peek()[0]
			fact("Made", clock(d.Created.Time))
			if r.Kind == "pod" {
				fact("State", cmp.Or(d.Summary["reason"], d.Summary["phase"]))
			}
			if r.Kind == "node" {
				fact("State", nodeState(d.Summary))
				guest := load(k.a, 0, func(ctx context.Context, c *client.Client) ([]client.NodeGuest, error) {
					return c.NodeGuests(ctx, k.id)
				})
				ui.DynamicOn(func() client.NodeGuest {
					for _, g := range guest.list.Get() {
						if g.Node == r.Name && g.VMID > 0 {
							return g
						}
					}
					return client.NodeGuest{}
				}, func(g client.NodeGuest) {
					if g.VMID > 0 {
						fact("Runs on", fmt.Sprintf("guest %d on %s, %s", g.VMID, g.On, g.ClusterName))
					}
				})
			}
			for _, o := range d.Owners {
				fact("Belongs to", o.Name+" ("+words(o.Kind)+")")
			}
			fact("Labels", pairs(d.Labels))
			for _, part := range d.Sections {
				if part.Title != "info" {
					ui.Text(words(part.Title)).Style(section)
				}
				for _, v := range part.Lines {
					fact(words(v.Label), v.Value)
				}
				for _, b := range part.Bars {
					fact(words(b.Label), b.Used+" of "+b.Hard)
				}
				if t := part.Table; t != nil {
					heads := make([]string, len(t.Columns))
					for i, c := range t.Columns {
						heads[i] = words(c)
					}
					small(heads, t.Rows, nil)
					if t.Truncated {
						ui.Text("There are more.").Style(muted)
					}
				}
			}
			if len(d.Containers) > 0 {
				ui.Text("Containers").Style(section)
				rows := [][]string{}
				for _, c := range d.Containers {
					state := words(strings.ReplaceAll(c.State, ":", ": "))
					if c.Waiting != nil {
						state = cmp.Or(c.Waiting.Reason, state)
					}
					if c.Last != nil {
						state += fmt.Sprintf(", before that %s (%d)", c.Last.Reason, c.Last.Code)
					}
					name := c.Name
					if c.Init {
						name += " (first)"
					}
					rows = append(rows, []string{name, c.Image, state, itoa(c.Restarts), pairs(c.Requests), pairs(c.Limits)})
				}
				small([]string{"Name", "Image", "State", "Restarts", "Asks for", "At most"}, rows, nil)
			}
			if len(d.Pods) > 0 {
				ui.Text("Pods").Style(section)
				rows := [][]string{}
				for _, p := range d.Pods {
					rows = append(rows, []string{p.Name, cmp.Or(p.Reason, p.Phase), p.Ready, itoa(p.Restarts)})
				}
				small([]string{"Name", "State", "Ready", "Restarts"}, rows, func(i int) { k.open(client.KubeRef{Kind: "pod", Namespace: d.Pods[i].Namespace, Name: d.Pods[i].Name}) })
				if d.MorePods {
					ui.Text("There are more pods.").Style(muted)
				}
			}
		})
	})
}

// source is an editor for YAML.
func source(text, label string, fixed bool) *editor.State {
	buf := editor.NewBuffer(text)
	buf.SetLanguage(editor.LanguageFor("a.yaml"))
	return &editor.State{Buffer: buf, ReadOnly: fixed, Label: label}
}

// yaml shows an object as YAML, and changes it.
func (k *kubeView) yaml(r client.KubeRef, l *loaded[*client.KubeDetail]) {
	a, q := k.a, questions()
	truth := ui.NewSignal[*string](nil) // what is being changed
	ui.DynamicOn(truth.Get, func(now *string) {
		if now != nil {
			k.editing(r, *now, func() { truth.Set(nil) }, func() {
				truth.Set(nil)
				l.again()
			})
			return
		}
		read := func() {
			c := a.client
			var text string
			a.work(func(ctx context.Context) (err error) { text, err = c.Manifest(ctx, r); return err }, func(err error) {
				switch {
				case client.SignedOut(err):
					a.leave(sessionOver)
				case err != nil:
					a.notify(err.Error())
				case k.opened.Peek() == r:
					truth.Set(&text)
				}
			})
		}
		ui.Row().Style(bar).Children(func() {
			about := "What the cluster itself writes is here too."
			switch r.Kind {
			case "secret":
				about = "The values are hidden."
			case "configmap":
				about = "The values are hidden. You see them when you change it."
			}
			ui.Text(about).Style(muted, push)
			ui.Button("Change it").OnClick(func() {
				if r.Kind == "secret" {
					q.ask("Show the values of “"+r.Name+"”?", "To change a secret, its values show here as plain text. The audit log notes that you read them.", read)
					return
				}
				read()
			})
		})
		l.shows("It is not there any more.")
		ui.DynamicOn(func() string {
			for _, d := range l.list.Get() {
				return d.YAML
			}
			return ""
		}, func(text string) {
			if text != "" {
				editor.View(source(text, "YAML", true)).Style(s.Grow(1), s.Width(s.Fill))
			}
		})
	})
}

// editing changes one object. The cluster first tells what would change.
func (k *kubeView) editing(r client.KubeRef, text string, cancel, done func()) {
	st := source(text, "YAML", false)
	next := ui.NewSignal[*change](nil)
	problem := ui.NewSignal("")
	ui.Row().Style(bar).Children(func() {
		ui.Text(func() string { return problem.Get() }).Style(warning, push)
		ui.Button("Cancel").OnClick(cancel)
		ui.PrimaryButton("See what changes").OnClick(func() {
			yaml := st.Buffer.String()
			k.try(func(ctx context.Context, c *client.Client, try bool) ([]client.Applied, error) {
				return c.Apply(ctx, r, yaml, try)
			}, next, problem)
		})
	})
	editor.View(st).Style(s.Grow(1), s.Width(s.Fill)).Focus()
	k.changing(next, done)
}

// change is what a text would do to the cluster.
type change struct {
	would []client.Applied
	apply func(context.Context, *client.Client, bool) ([]client.Applied, error)
}

// try asks what a text would do.
func (k *kubeView) try(apply func(context.Context, *client.Client, bool) ([]client.Applied, error), next *ui.Signal[*change], problem *ui.Signal[string]) {
	a := k.a
	c := a.client
	problem.Set("")
	var would []client.Applied
	a.work(func(ctx context.Context) (err error) { would, err = apply(ctx, c, true); return err }, func(err error) {
		switch {
		case client.SignedOut(err):
			a.leave(sessionOver)
		case err != nil:
			problem.Set(err.Error())
		case len(would) == 1 && would[0].Problem() != "":
			problem.Set(would[0].Problem())
		case len(would) == 1 && would[0].Action == "unchanged":
			problem.Set("Nothing changes.")
		default:
			next.Set(&change{would, apply})
		}
	})
}

var actionWords = map[string]string{"create": "New", "update": "Changes", "unchanged": "Stays as it is", "failed": "Refused"}

// changing shows what a text would do, and does it.
func (k *kubeView) changing(next *ui.Signal[*change], done func()) {
	ui.DialogFor(next, func(n *change, panel ui.Element) {
		panel.Label("What changes").Style(s.Width(860), s.MaxWidth(860))
		at := ui.NewSignal(max(0, slices.IndexFunc(n.would, func(w client.Applied) bool { return w.Action == "update" })))
		refused := slices.ContainsFunc(n.would, func(w client.Applied) bool { return w.Action == "failed" })
		ui.Text("What changes").Style(title)
		if len(n.would) > 1 {
			rows := [][]string{}
			for _, w := range n.would {
				rows = append(rows, []string{w.Name, w.Kind, w.Namespace, actionWords[w.Action], w.Problem()})
			}
			ui.ScrollView().Style(s.Width(s.Fill), s.Height(130)).Children(func() {
				small([]string{"Name", "Kind", "Namespace", "What happens", "Why"}, rows, at.Set)
			})
		}
		ui.DynamicOn(at.Get, func(i int) {
			w := n.would[i]
			if w.Pending {
				ui.Text("Its namespace is made at the same time, so the cluster cannot check it yet.").Style(muted)
				return
			}
			lang, before, after := editor.LanguageFor("a.yaml"), editor.NewBuffer(w.Before), editor.NewBuffer(w.After)
			before.SetLanguage(lang)
			after.SetLanguage(lang)
			editor.DiffView(&editor.DiffState{Old: before, New: after, Layout: editor.DiffUnified}).Style(s.Width(s.Fill), s.Height(330))
		})
		if refused {
			ui.Text("The cluster refuses some of it. The rest is still applied if you go on.").Style(warning)
		}
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { next.Set(nil) })
			ui.PrimaryButton("Apply it").OnClick(func() {
				next.Set(nil)
				a := k.a
				c := a.client
				var got []client.Applied
				a.work(func(ctx context.Context) (err error) { got, err = n.apply(ctx, c, false); return err }, func(err error) {
					switch {
					case client.SignedOut(err):
						a.leave(sessionOver)
						return
					case err != nil:
						a.notify(err.Error())
						return
					}
					for _, w := range got {
						if why := w.Problem(); why != "" {
							a.notify(w.Name + ": " + why)
							if len(got) == 1 {
								return
							}
						}
					}
					a.notify("The cluster has the changes")
					done()
				})
			})
		})
	})
}

// importing is the dialog that adds objects from YAML.
func (k *kubeView) importing(open *ui.Signal[bool]) {
	next := ui.NewSignal[*change](nil)
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Add from YAML").Style(s.Width(760), s.MaxWidth(760))
		st := source("", "YAML to add", false)
		namespace, problem := ui.NewSignal(cmp.Or(k.namespace.Peek(), "default")), ui.NewSignal("")
		ui.Text("Add from YAML").Style(title)
		ui.Text("One object or several, with “---” between them. Objects that are there already are changed.").Style(muted)
		editor.View(st).Style(s.Width(s.Fill), s.Height(320)).Focus()
		ui.Field("Namespace for those that name none", func() { ui.Select(namespace, k.names.list).Style(s.Width(260)) })
		ui.Show(func() bool { return problem.Get() != "" }, func() { ui.Text(problem).Style(warning) })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(false) })
			ui.PrimaryButton("See what changes").OnClick(func() {
				yaml, namespace := st.Buffer.String(), namespace.Peek()
				k.try(func(ctx context.Context, c *client.Client, try bool) ([]client.Applied, error) {
					return c.ImportYAML(ctx, k.id, namespace, yaml, try)
				}, next, problem)
			})
		})
	})
	k.changing(next, func() {
		open.Set(false)
		k.names.again()
		k.changed.Update(func(n int) int { return n + 1 })
	})
}

// logs shows the end of a log. Every reading is noted in the audit log, so it is
// only read when the user asks.
func (k *kubeView) logs(r client.KubeRef, l *loaded[*client.KubeDetail]) {
	container, before := ui.NewSignal(""), ui.NewSignal(false)
	names := func() (out []string) {
		for _, d := range l.list.Get() {
			for _, c := range d.Containers {
				out = append(out, c.Name)
			}
		}
		return out
	}
	again := func() {}
	ui.Row().Style(bar).Children(func() {
		ui.SelectNamed(container, func() []string { return append([]string{""}, names()...) }, func(v string) string { return cmp.Or(v, "First container") }).Label("Container")
		ui.Checkbox(before, "Before the last restart")
		ui.Box().Style(push)
		ui.Button("Read again").OnClick(func() { again() })
	})
	type choice struct {
		container string
		before    bool
	}
	ui.DynamicOn(func() choice { return choice{container.Get(), before.Get()} }, func(at choice) {
		log := load(k.a, 0, func(ctx context.Context, c *client.Client) ([]string, error) {
			text, err := c.PodLog(ctx, k.id, r.Namespace, r.Name, at.container, at.before)
			if text == "" {
				return nil, err
			}
			return []string{strings.TrimRight(text, "\n")}, err
		})
		again = log.again
		log.shows("The log is empty.")
		ui.DynamicOn(func() string { return first(log.list.Get()) }, func(text string) {
			if text == "" {
				return
			}
			buf := editor.NewBuffer(text)
			st := &editor.State{Buffer: buf, ReadOnly: true, Label: "Log", LineNumbers: editor.LineNumbersOff, NoFolding: true}
			editor.View(st).Style(s.Grow(1), s.Width(s.Fill))
			st.GoTo(editor.Pos{Line: buf.LineCount() - 1})
		})
	})
}

func (k *kubeView) revisions(r client.KubeRef, again func()) {
	l := load(k.a, 0, func(ctx context.Context, c *client.Client) ([]client.Revision, error) { return c.Revisions(ctx, r) })
	id := func(v client.Revision) int { return v.Number }
	chosen, q := ui.NewSignal(0), questions()
	current := ui.NewMemoFunc(func() *client.Revision { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Go back to it").Disabled(func() bool { v := current.Get(); return v == nil || v.Current }).OnClick(func() {
			if v := current.Peek(); v != nil {
				n := v.Number
				q.ask(fmt.Sprintf("Go back to version %d?", n), "Every pod is replaced by one of that version. What a pod keeps only in its own files is lost.", func() {
					k.do(fmt.Sprintf("“%s” goes back to version %d", r.Name, n), func(ctx context.Context, c *client.Client) error { return c.RollBackTo(ctx, r, n) }, func() {
						l.again()
						again()
					})
				})
			}
		})
		ui.Box().Style(push)
	})
	l.shows("The cluster keeps no earlier versions.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Version", Width: 90}, {Title: "Made", Width: 150}, {Title: "Images", MinWidth: 240}, {Title: "Pods", Width: 70}, {Title: "In use", Width: 80}}, func(v client.Revision, col int) {
		ui.Text([...]string{itoa(v.Number), clock(v.Created.Time), strings.Join(v.Images, ", "), itoa(v.Replicas), map[bool]string{true: "yes"}[v.Current]}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v client.Revision) string { return "Version " + itoa(v.Number) }).Label("Earlier versions").Style(s.Grow(1))
}

// happened shows the events of the cluster.
func (k *kubeView) happened() {
	ui.DynamicOn(k.namespace.Get, func(namespace string) { k.events(namespace, "") })
}

func (k *kubeView) events(namespace, name string) {
	l := load(k.a, objectsEvery, func(ctx context.Context, c *client.Client) ([]client.KubeEvent, error) {
		return c.KubeEvents(ctx, k.id, namespace, name)
	})
	bad, search := ui.NewSignal(false), ui.NewSignal("")
	type row struct {
		client.KubeEvent
		at int
	}
	shown := ui.NewMemoFunc(func() (out []row) {
		for i, e := range l.list.Get() {
			if (!bad.Get() || e.Type != "Normal") && has(search.Get(), e.Reason, e.Message, e.Object) {
				out = append(out, row{e, i})
			}
		}
		return out
	}, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Checkbox(bad, "Only warnings")
		ui.Box().Style(push)
		ui.SearchField(search).Label("Search these").Style(s.Width(200))
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("The cluster noted nothing lately.")
	ui.Table(shown, func(e row) int { return e.at }, []ui.TableColumn{{Title: "Last", Width: 140}, {Title: "Object", Width: 190}, {Title: "Reason", Width: 130}, {Title: "Message", MinWidth: 240}, {Title: "Times", Width: 60, Align: s.End}}, func(e row, col int) {
		t := ui.Text([...]string{clock(e.Last.Time), e.Object, words(e.Reason), e.Message, itoa(e.Count)}[col]).Style(single)
		if col == 2 && e.Type == "Warning" {
			t.Style(warning)
		}
		if col == 3 {
			t.Tooltip(e.Message)
		}
	}).RowLabel(func(e row) string { return e.Reason }).Label("What happened").Style(s.Grow(1))
}
