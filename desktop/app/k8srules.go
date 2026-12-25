package app

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// admission are the rules ProxCenter offers, in the order they show.
var admission = []struct{ id, title, about string }{
	{"allowed-registries", "Only images from known registries", "Pods start only with images of the registries you list."},
	{"disallow-latest", "Images name their version", "An image without a version, or with “latest”, can change without anyone noticing."},
	{"require-resources", "Containers say what they need", "Every container says how much memory and processor time it asks for, so that nodes are not filled up by surprise."},
	{"service-exposure", "Members open nothing to the outside", "Members of projects make only the kinds of services that the cluster allows them."},
	{"disallow-default-namespace", "Nothing in the namespace “default”", "Everything has a namespace of its own."},
	{"required-labels", "Workloads carry labels", "Every workload has the labels you list, such as who owns it."},
	{"pod-security", "Pods without dangerous rights", "Pods cannot take over their node."},
	{"protect-proxcenter-objects", "Only ProxCenter changes its own", "What ProxCenter manages in the cluster is not changed by others."},
}

// ruleRow is a rule of ProxCenter, or a policy of someone else.
type ruleRow struct {
	id, title, state, problem string
	broken                    int
	ours                      bool
}

func ruleRows(p client.Policies) (out []ruleRow) {
	if p.Presence == "" {
		return nil
	}
	for _, r := range admission {
		set, row := p.Settings.Rules[r.id], ruleRow{id: r.id, title: r.title, state: "Off", broken: p.Counts[r.id], ours: true}
		if set.Enabled {
			row.state = "Reports"
			if set.Mode == "Enforce" {
				row.state = "Refuses"
			}
			if at, there := p.Policies.Ours[r.id]; there && at.Ready != nil && !*at.Ready {
				row.problem = cmp.Or(at.Message, "Kyverno did not take it.")
			}
		}
		out = append(out, row)
	}
	for _, e := range p.Policies.External {
		state := "Reports"
		if slices.Contains(e.Actions, "Deny") {
			state = "Refuses"
		}
		out = append(out, ruleRow{id: "other/" + e.Name, title: e.Name, state: state, problem: e.Message})
	}
	return out
}

func (k *kubeView) rules() {
	l := just(k.a, 0, func(ctx context.Context, c *client.Client) (client.Policies, error) { return c.KubePolicies(ctx, k.id) })
	rows := ui.NewMemoFunc(func() []ruleRow { return ruleRows(l.now()) }, nil)
	id := func(r ruleRow) string { return r.id }
	chosen, editing, q := ui.NewSignal(""), ui.NewSignal(""), questions()
	may := func() bool { return l.now().CanManage }
	current := ui.NewMemoFunc(func() *ruleRow { return pick(rows.Get(), id, chosen.Get()) }, nil)
	change := func(r ruleRow) {
		if r.ours && ui.Untrack(may) {
			editing.Set(r.id)
		}
	}
	save := func(done string, rules map[string]client.PolicyRule, closed bool) {
		k.do(done, func(ctx context.Context, c *client.Client) error { return c.SavePolicies(ctx, k.id, rules, closed) }, l.again)
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Change the rule").Disabled(func() bool { r := current.Get(); return !may() || r == nil || !r.ours }).OnClick(func() {
			if r := current.Peek(); r != nil {
				change(*r)
			}
		})
		ui.Show(may, func() {
			ui.Button(func() string {
				if l.now().Settings.Closed {
					return "Let through what cannot be checked"
				}
				return "Refuse what cannot be checked"
			}).OnClick(func() {
				now := ui.Untrack(l.now)
				next := !now.Settings.Closed
				title, detail := "Let through what cannot be checked?", "When Kyverno does not answer, changes to the cluster go through without a check."
				if next {
					title, detail = "Refuse what cannot be checked?", "When Kyverno does not answer, nobody can start or change anything in the cluster until it is back."
				}
				q.ask(title, detail, func() { save("The setting is saved", now.Settings.Rules, next) })
			})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.failed()
	ui.DynamicOn(func() string { return l.now().Presence }, func(presence string) {
		about := map[string]string{
			"absent":     "Kyverno, which checks these rules, is not in this cluster.",
			"foreign":    "This Kyverno was not installed by ProxCenter, so its rules are only shown.",
			"proxcenter": "Kyverno checks everything that comes into the cluster. A rule first only reports. Let it refuse once nothing breaks it.",
		}[presence]
		if about != "" {
			ui.Text(about).Style(muted, s.Padding(0, 12, 8))
		}
	})
	ui.Table(rows, id, []ui.TableColumn{{Title: "Rule", MinWidth: 250}, {Title: "What it does", Width: 110}, {Title: "Broken by", Width: 90, Align: s.End}, {Title: "Made here", Width: 90}, {Title: "Problem", MinWidth: 160}}, func(r ruleRow, col int) {
		broken := "–"
		if r.broken > 0 {
			broken = itoa(r.broken)
		}
		t := ui.Text([...]string{r.title, r.state, broken, map[bool]string{true: "yes", false: "no"}[r.ours], r.problem}[col]).Style(single)
		if col == 4 {
			t.Style(warning).Tooltip(r.problem)
		}
	}).Select(chosen).OnActivate(change).RowLabel(func(r ruleRow) string { return r.title }).Label("Rules").Style(s.Grow(1))

	ui.DialogFor(editing, func(id string, panel ui.Element) {
		panel.Label("Rule").Style(s.Width(500))
		about := admission[slices.IndexFunc(admission, func(r struct{ id, title, about string }) bool { return r.id == id })]
		now := ui.Untrack(l.now)
		was := now.Settings.Rules[id]
		at := 0
		if was.Enabled {
			at = 1
			if was.Mode == "Enforce" {
				at = 2
			}
		}
		does, excluded := ui.NewSignal(at), ui.NewSignal(strings.Join(was.Excluded, ", "))
		list, isLevel, isLimit := ui.NewSignal(""), ui.NewSignal(0), ui.NewSignal(was.Params["cpuLimit"] == true)
		key := map[string]string{"allowed-registries": "registries", "required-labels": "labels"}[id]
		if all, _ := was.Params[key].([]any); key != "" {
			var texts []string
			for _, v := range all {
				texts = append(texts, fmt.Sprint(v))
			}
			list.Set(strings.Join(texts, ", "))
		}
		if was.Params["level"] == "restricted" {
			isLevel.Set(1)
		}
		ui.Text(about.title).Style(title)
		ui.Text(about.about)
		ui.Segmented(does, "Off", "Only report", "Refuse")
		ui.Show(func() bool { return does.Get() == 2 }, func() {
			ui.DynamicOn(func() int { return now.Counts[id] }, func(n int) {
				text := "The cluster then refuses what breaks this rule. What runs already goes on until it is started again."
				if n > 0 {
					text += fmt.Sprintf(" %d things break it now.", n)
				}
				ui.Text(text).Style(warning)
			})
		})
		switch id {
		case "allowed-registries":
			ui.Field("Registries", func() { ui.TextInput(list).Placeholder("registry.example.com, docker.io/library") }).Description("With commas between them.")
		case "required-labels":
			ui.Field("Labels", func() { ui.TextInput(list).Placeholder("team, app.kubernetes.io/name") }).Description("With commas between them.")
		case "require-resources":
			ui.Checkbox(isLimit, "Containers also need an upper limit for processor time")
		case "pod-security":
			ui.Field("How strict", func() { ui.Segmented(isLevel, "Usual", "Strict") }).Description("Strict pods also cannot run as the root user.")
		}
		if id != "disallow-default-namespace" {
			ui.Field("Namespaces it leaves alone", func() { ui.TextInput(excluded).Placeholder("none") }).Description("With commas between them. Those of the system are always left alone.")
		}
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { editing.Set("") })
			ui.PrimaryButton("Save").Disabled(func() bool { return key != "" && does.Get() > 0 && len(split(list.Get())) == 0 }).OnClick(func() {
				next := client.PolicyRule{Enabled: does.Peek() > 0, Mode: [...]string{"Audit", "Audit", "Enforce"}[does.Peek()], Params: map[string]any{}, Excluded: split(excluded.Peek())}
				switch {
				case key != "":
					next.Params[key] = split(list.Peek())
				case id == "require-resources":
					next.Params["cpuLimit"] = isLimit.Peek()
				case id == "pod-security":
					next.Params["level"] = [...]string{"baseline", "restricted"}[isLevel.Peek()]
				}
				rules := maps.Clone(now.Settings.Rules)
				rules[id] = next
				editing.Set("")
				save("The rule is saved", rules, now.Settings.Closed)
			})
		})
	})
}

// split reads names with commas or spaces between them.
func split(text string) []string {
	return append([]string{}, strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' })...)
}

func (k *kubeView) violations() {
	l := load(k.a, 0, func(ctx context.Context, c *client.Client) ([]client.Violation, error) {
		return c.Violations(ctx, k.id)
	})
	type broken struct {
		client.Violation
		at int
	}
	search := ui.NewSignal("")
	rule := func(v client.Violation) string {
		for _, r := range admission {
			if r.id == v.Rule {
				return r.title
			}
		}
		return v.Policy
	}
	shown := ui.NewMemoFunc(func() (out []broken) {
		in := k.namespace.Get()
		for i, v := range l.list.Get() {
			if (in == "" || v.Namespace == in) && has(search.Get(), rule(v), v.Name, v.Namespace, v.Message) {
				out = append(out, broken{v, i})
			}
		}
		return out
	}, nil)
	chosen := ui.NewSignal("")
	key := func(v broken) string { return itoa(v.at) }
	open := func(v broken) {
		if kind := strings.ToLower(v.Kind); kubeKinds[kind].one != "" {
			k.open(client.KubeRef{Kind: kind, Namespace: v.Namespace, Name: v.Name})
		}
	}
	ui.Row().Style(bar).Children(func() {
		details(shown, key, chosen, open)
		ui.Text("What breaks a rule now.").Style(muted, push)
		ui.SearchField(search).Label("Search these").Style(s.Width(200))
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("Nothing breaks a rule.")
	ui.Table(shown, key, []ui.TableColumn{{Title: "Rule", MinWidth: 200}, {Title: "Broken by", MinWidth: 150}, {Title: "Namespace", Width: 120}, {Title: "Why", MinWidth: 200}, {Title: "Seen", Width: 140}}, func(v broken, col int) {
		ui.Text([...]string{rule(v.Violation), v.Name + " (" + words(v.Kind) + ")", v.Namespace, v.Message, clock(v.At.Time)}[col]).Style(single).Tooltip(v.Message)
	}).Select(chosen).OnActivate(open).RowLabel(func(v broken) string { return v.Name }).Label("Broken rules").Style(s.Grow(1))
}

var netStates = map[string]string{"open": "Everyone", "partial": "Partly limited", "isolated": "Only what is allowed"}

func (k *kubeView) network() {
	l := load(k.a, 0, func(ctx context.Context, c *client.Client) ([]client.NetSpace, error) { return c.NetSpaces(ctx, k.id) })
	name := func(v client.NetSpace) string { return v.Name }
	chosen, allowing := ui.NewSignal(k.namespace.Peek()), ui.NewSignal("")
	current := ui.NewMemoFunc(func() *client.NetSpace { return pick(l.list.Get(), name, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Text("Who may reach the pods of each namespace.").Style(muted, push)
		ui.Button("Add a rule").Disabled(func() bool { v := current.Get(); return v == nil || !v.Editable }).OnClick(func() { allowing.Set(chosen.Peek()) })
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No namespaces.")
	ui.Table(l.list, name, []ui.TableColumn{{Title: "Namespace", MinWidth: 160}, {Title: "Project", MinWidth: 130}, {Title: "Who gets in", Width: 160}, {Title: "Protected workloads", Width: 175}, {Title: "Rules", Width: 70, Align: s.End}}, func(v client.NetSpace, col int) {
		project, apps := "–", "–"
		if v.Project != nil {
			project = v.Project.Name
		}
		if v.Apps != nil {
			apps = fmt.Sprintf("%d of %d", v.Apps.Protected, v.Apps.Total)
		}
		ui.Text([...]string{v.Name, project, named(netStates, v.State), apps, itoa(len(v.Policies))}[col]).Style(single)
	}).Select(chosen).RowLabel(name).Label("Namespaces").Style(s.Grow(1))
	ui.DynamicOn(func() string {
		if v := current.Get(); v != nil {
			return v.Name + fmt.Sprint(v.Policies)
		}
		return ""
	}, func(key string) {
		if key != "" {
			k.netRules(*current.Peek(), l.again)
		}
	})
	k.allowing(allowing, l.again)
}

var origins = map[string]string{"isolation": "The project", "proxcenter": "ProxCenter", "external": "Someone else", "cilium": "Cilium"}

// netRules shows the rules of one namespace under the list.
func (k *kubeView) netRules(v client.NetSpace, again func()) {
	id := func(p client.NetPolicy) string { return p.Name }
	picked, q := ui.NewSignal(""), questions()
	may := func() bool { p := pick(v.Policies, id, picked.Get()); return p != nil && p.Removable && v.Editable }
	ui.Row().Style(bar).Children(func() {
		ui.Text("Rules of “"+v.Name+"”").Style(s.FontWeight(s.Bold), push)
		ui.Button("Delete the rule").Disabled(func() bool { return !may() }).OnClick(func() {
			name := picked.Peek()
			q.ask("Delete the rule “"+name+"”?", "What it lets in no longer gets in. When it is the last rule, everyone gets in again.", func() {
				k.do("The rule is deleted", func(ctx context.Context, c *client.Client) error { return c.DropRule(ctx, k.id, v.Name, name) }, again)
			})
		})
	})
	if len(v.Policies) == 0 {
		ui.Text("No rules, so everyone in the cluster gets in.").Style(muted, s.Padding(0, 12, 12))
		return
	}
	limited := map[bool]string{true: "only what it allows", false: "everything"}
	ui.Table(v.Policies, id, []ui.TableColumn{{Title: "Rule", MinWidth: 260}, {Title: "Made by", Width: 130}, {Title: "Comes in", Width: 150}, {Title: "Goes out", Width: 150}}, func(p client.NetPolicy, col int) {
		ui.Text([...]string{p.Name, named(origins, p.Origin), limited[p.Ingress], limited[p.Egress]}[col]).Style(single)
	}).Select(picked).OnActivate(func(p client.NetPolicy) {
		if p.Origin != "cilium" {
			k.open(client.KubeRef{Kind: "networkpolicy", Namespace: v.Name, Name: p.Name})
		}
	}).RowLabel(id).Label("Rules of the namespace").Style(s.Height(150))
}

// allowing is the dialog that adds a network rule.
func (k *kubeView) allowing(opened *ui.Signal[string], done func()) {
	ui.DialogFor(opened, func(namespace string, panel ui.Element) {
		panel.Label("Add a network rule").Style(s.Width(480))
		presets := []string{"same-namespace", "same-project", "from-ingress", "cidr", "deny-all"}
		names := map[string]string{"same-namespace": "Pods of the same namespace", "same-project": "Pods of the same project", "from-ingress": "Web traffic through the ingress controller", "cidr": "A network", "deny-all": "Nobody"}
		preset, network, ports := ui.NewSignal(presets[0]), ui.NewSignal(""), ui.NewSignal("")
		read := func(text string) (out []client.PortRule, ok bool) {
			for _, one := range split(text) {
				number, protocol, _ := strings.Cut(strings.ToUpper(one), "/")
				n, err := strconv.Atoi(number)
				if protocol = cmp.Or(protocol, "TCP"); err != nil || n < 1 || n > 65535 || protocol != "TCP" && protocol != "UDP" {
					return nil, false
				}
				out = append(out, client.PortRule{Protocol: protocol, Port: n})
			}
			return out, true
		}
		ui.Text("Who may reach “" + namespace + "”").Style(title)
		ui.RadioGroup(func() {
			for _, p := range presets {
				ui.Radio(preset, p, names[p])
			}
		}).Label("Who gets in")
		ui.DynamicOn(preset.Get, func(p string) {
			if p == "cidr" {
				ui.Field("Network", func() { ui.TextInput(network).Placeholder("10.0.0.0/24") })
				ui.Field("Ports", func() { ui.TextInput(ports).Placeholder("all") }).Description("Such as 443, 53/udp. With commas between them.")
			}
		})
		ui.Text("With the first rule, everyone no rule lets in stays out.").Style(warning)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set("") })
			ui.PrimaryButton("Add it").Disabled(func() bool {
				_, ok := read(ports.Get())
				return preset.Get() == "cidr" && (strings.TrimSpace(network.Get()) == "" || !ok)
			}).OnClick(func() {
				what, from := preset.Peek(), network.Peek()
				rules, _ := read(ports.Peek())
				opened.Set("")
				k.do("The rule is added", func(ctx context.Context, c *client.Client) error {
					return c.AllowIn(ctx, k.id, namespace, what, from, rules)
				}, done)
			})
		})
	})
}
