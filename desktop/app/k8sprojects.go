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

// part is do for a change the cluster can take in part, so that what became of it
// is read again even after an error.
func (k *kubeView) part(done string, f func(context.Context, *client.Client) error, after func()) {
	c := k.a.client
	k.a.work(func(ctx context.Context) error { return f(ctx, c) }, func(err error) {
		if client.SignedOut(err) {
			k.a.leave(sessionOver)
			return
		}
		if err != nil {
			done = err.Error()
		}
		k.a.notify(done)
		after()
	})
}

// kubeLimits writes a quota in words.
func kubeLimits(q *client.KubeQuota) string {
	if q == nil {
		return "none"
	}
	var out []string
	if q.CPU != "" {
		out = append(out, q.CPU+" processors")
	}
	if q.Memory != "" {
		out = append(out, q.Memory+" memory")
	}
	if q.Pods > 0 {
		out = append(out, many(q.Pods, "pod"))
	}
	return cmp.Or(strings.Join(out, ", "), "none")
}

type getter = func(*ui.Signal[string]) string

// limiting asks for a quota. read returns nil for no limits, and false for what is
// no number.
func limiting(now *client.KubeQuota) (read func(getter) (*client.KubeQuota, bool)) {
	q := client.KubeQuota{}
	if now != nil {
		q = *now
	}
	pods := ""
	if q.Pods > 0 {
		pods = itoa(q.Pods)
	}
	cpu, memory, most := ui.NewSignal(q.CPU), ui.NewSignal(q.Memory), ui.NewSignal(pods)
	ui.Row().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
		for _, f := range []struct {
			label, hint string
			value       *ui.Signal[string]
		}{{"Processors", "4", cpu}, {"Memory", "8Gi", memory}, {"Pods", "20", most}} {
			ui.Column().Style(s.Grow(1), s.Basis(0), s.Align(s.Stretch)).Children(func() {
				ui.Field(f.label, func() { ui.TextInput(f.value).Placeholder(f.hint).Style(s.Width(s.Fill)) })
			})
		}
	})
	return func(get getter) (*client.KubeQuota, bool) {
		out := client.KubeQuota{CPU: strings.TrimSpace(get(cpu)), Memory: strings.TrimSpace(get(memory))}
		if text := strings.TrimSpace(get(most)); text != "" {
			n, err := strconv.Atoi(text)
			if err != nil || n < 1 {
				return nil, false
			}
			out.Pods = n
		}
		if out == (client.KubeQuota{}) {
			return nil, true
		}
		return &out, true
	}
}

func (k *kubeView) projects() {
	l := just(k.a, 0, func(ctx context.Context, c *client.Client) (client.KubeProjects, error) {
		return c.KubeProjects(ctx, k.id)
	})
	rows := ui.NewMemoFunc(func() []client.KubeProject { return l.now().Projects }, nil)
	id := func(p client.KubeProject) string { return p.ID }
	chosen, exposing, sure := ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal[*typed](nil)
	editing, joining, members := ui.NewSignal[*client.KubeProject](nil), ui.NewSignal(""), ui.NewSignal[*client.KubeProject](nil)
	current := ui.NewMemoFunc(func() *client.KubeProject { return pick(rows.Get(), id, chosen.Get()) }, nil)
	all := func(client.KubeProject) bool { return l.now().Access.All }
	button := func(label string, may func(client.KubeProject) bool, do func(client.KubeProject)) {
		ui.Button(label).Disabled(func() bool { p := current.Get(); return p == nil || !may(*p) }).OnClick(func() {
			if p := current.Peek(); p != nil {
				do(*p)
			}
		})
	}
	none := func() bool { return !l.now().Access.All }
	ui.Row().Style(bar).Children(func() {
		ui.Button("New project").Disabled(none).OnClick(func() { editing.Set(&client.KubeProject{Isolated: true}) })
		button("Change", all, func(p client.KubeProject) { editing.Set(&p) })
		button("Members", all, func(p client.KubeProject) { members.Set(&p) })
		button("Its namespaces", all, func(p client.KubeProject) { joining.Set(p.ID) })
		button("Delete the project", all, func(p client.KubeProject) {
			sure.Set(&typed{"Delete the project “" + p.Name + "”?", "Its members lose their rights in it. Its namespaces stay with everything in them, but nothing keeps other pods in the cluster from reaching them any more.", p.Name, "Delete it", func() {
				k.part("“"+p.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteKubeProject(ctx, k.id, p.ID) }, l.again)
			}})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		button("Write the network rules again", func(p client.KubeProject) bool { return p.Isolated }, func(p client.KubeProject) {
			k.part("The network rules of “"+p.Name+"” are as they should be", func(ctx context.Context, c *client.Client) error { return c.SeparateAgain(ctx, k.id, p.ID) }, l.again)
		})
		ui.Button("What members may open").Disabled(none).OnClick(func() { exposing.Set(true) })
	})
	l.failed()
	ui.Show(func() bool { return len(l.list.Get()) > 0 && len(rows.Get()) == 0 }, func() {
		ui.Text("No projects. A project groups namespaces for the people who work in them.").Style(muted, s.Padding(8, 12))
	})
	ui.Table(rows, id, []ui.TableColumn{{Title: "Project", MinWidth: 110}, {Title: "Namespaces", MinWidth: 150}, {Title: "Members", Width: 80, Align: s.End}, {Title: "Limits of each namespace", MinWidth: 240}, {Title: "Network", Width: 90}, {Title: "Description", MinWidth: 140}}, func(p client.KubeProject, col int) {
		ui.Text([...]string{p.Name, cmp.Or(strings.Join(p.Namespaces, ", "), "–"), count(p.Members), kubeLimits(p.Quota), map[bool]string{true: "separate", false: "open"}[p.Isolated], p.Description}[col]).Style(single)
	}).Select(chosen).OnActivate(func(p client.KubeProject) {
		if !ui.Untrack(none) {
			editing.Set(&p)
		}
	}).RowLabel(func(p client.KubeProject) string { return p.Name }).Label("Projects").Style(s.Grow(1))

	k.a.typing(sure)
	ui.DialogFor(editing, func(p *client.KubeProject, panel ui.Element) {
		panel.Label("Project").Style(s.Width(480))
		name, about, isolated := ui.NewSignal(p.Name), ui.NewSignal(p.Description), ui.NewSignal(p.Isolated)
		heading := "New project"
		if p.ID != "" {
			heading = "Change “" + p.Name + "”"
		}
		ui.Text(heading).Style(title)
		ui.Field("Name", func() { ui.TextInput(name).Placeholder("web-team").Focus() }).Description("Small letters, digits and hyphens.")
		ui.Field("Description", func() { ui.TextInput(about) })
		ui.Text("Limits of each namespace that is made in it").Style(section)
		read := limiting(p.Quota)
		ui.Checkbox(isolated, "Keep its network separate")
		ui.Text("Pods of other projects then cannot reach those of this one. Web traffic still comes in.").Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { editing.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool {
				_, ok := read((*ui.Signal[string]).Get)
				return !ok || strings.TrimSpace(name.Get()) == ""
			}).OnClick(func() {
				next := *p
				next.Name, next.Description, next.Isolated = strings.TrimSpace(name.Peek()), strings.TrimSpace(about.Peek()), isolated.Peek()
				next.Quota, _ = read((*ui.Signal[string]).Peek)
				editing.Set(nil)
				k.part("“"+next.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveKubeProject(ctx, k.id, next) }, l.again)
			})
		})
	})
	ui.Dialog(exposing, func(panel ui.Element) {
		panel.Label("What members may open").Style(s.Width(440))
		now := ui.Untrack(l.now).Exposure
		port, balancer := ui.NewSignal(now.NodePort), ui.NewSignal(now.LoadBalancer)
		ui.Text("What members may open").Style(title)
		ui.Text("Members of projects can always make services inside the cluster, and ingresses. These reach outside, past the ingress controller:")
		ui.Checkbox(port, "Services on a port of every node")
		ui.Checkbox(balancer, "Services with an address of their own")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { exposing.Set(false) })
			ui.PrimaryButton("Save").OnClick(func() {
				next := client.Exposure{NodePort: port.Peek(), LoadBalancer: balancer.Peek()}
				exposing.Set(false)
				k.do("What members may open is saved", func(ctx context.Context, c *client.Client) error { return c.SetExposure(ctx, k.id, next) }, l.again)
			})
		})
	})
	ui.DialogFor(joining, func(at string, panel ui.Element) { k.joins(panel, at, rows, func() { joining.Set("") }, l.again) })
	ui.DialogFor(members, func(p *client.KubeProject, panel ui.Element) {
		k.members(panel, p, func() { members.Set(nil) }, l.again)
	})
}

// joins is the dialog with the namespaces of a project.
func (k *kubeView) joins(panel ui.Element, id string, projects *ui.Memo[[]client.KubeProject], shut, again func()) {
	panel.Label("Namespaces of a project").Style(s.Width(460))
	current := func() client.KubeProject {
		if p := pick(projects.Get(), func(p client.KubeProject) string { return p.ID }, id); p != nil {
			return *p
		}
		return client.KubeProject{}
	}
	join := func(name string, in bool) {
		done := "“" + name + "” belongs to the project"
		if !in {
			done = "“" + name + "” belongs to no project"
		}
		k.part(done, func(ctx context.Context, c *client.Client) error { return c.JoinProject(ctx, k.id, id, name, in) }, again)
	}
	ui.Text("Namespaces of “" + ui.Untrack(current).Name + "”").Style(title)
	ui.DynamicOn(func() string { return strings.Join(current().Namespaces, " ") }, func(have string) {
		if have == "" {
			ui.Text("It has none yet.").Style(muted)
		}
		for _, name := range strings.Fields(have) {
			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center)).Children(func() {
				ui.Text(name).Style(push)
				ui.Button("Take out").Label("Take out " + name).OnClick(func() { join(name, false) })
			})
		}
		free := func() []string {
			return slices.DeleteFunc(slices.Clone(k.names.list.Get()), func(n string) bool {
				return slices.ContainsFunc(projects.Get(), func(p client.KubeProject) bool { return slices.Contains(p.Namespaces, n) })
			})
		}
		more := ui.NewSignal("")
		ui.Field("Another namespace", func() { oneOf(more, free, itself) }).Description("The members can then work in it. Its new pods lose dangerous rights.")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Close").OnClick(shut)
			ui.PrimaryButton("Put it in").Disabled(func() bool { return more.Get() == "" }).OnClick(func() { join(more.Peek(), true) })
		})
	})
}

func projectRole(id, name string) string {
	for _, r := range client.ProjectRoles {
		if r.ID == id {
			return r.Name
		}
	}
	return name
}

// members shows who works in a project.
func (k *kubeView) members(panel ui.Element, p *client.KubeProject, shut, changed func()) {
	panel.Label("Members of a project").Style(s.Width(540))
	l := load(k.a, 0, func(ctx context.Context, c *client.Client) ([]client.ProjectMember, error) {
		return c.ProjectMembers(ctx, p.ID)
	})
	people := load(k.a, 0, func(ctx context.Context, c *client.Client) ([]client.Account, error) { return c.Accounts(ctx) })
	account := func(v client.Account) string { return v.ID }
	q := questions()
	again := func() {
		l.again()
		changed()
	}
	ui.Text("Members of “" + p.Name + "”").Style(title)
	l.shows("Nobody yet. People with a role in the whole cluster are not listed here.")
	ui.DynamicOn(func() string { return fmt.Sprint(l.list.Get()) }, func(string) {
		for _, m := range l.list.Peek() {
			who := cmp.Or(m.User.Name, m.User.Email)
			ui.Row().Style(s.Width(s.Fill), s.Gap(12), s.Align(s.Center)).Children(func() {
				ui.Text(who).Style(s.Width(200), single).Tooltip(m.User.Email)
				ui.Text(projectRole(m.Role.ID, m.Role.Name)).Style(push)
				ui.Button("Take the role away").Label("Take the role of " + who + " away").OnClick(func() {
					q.ask("Take the role of "+who+" away?", "They can no longer work in this project. Their kubectl access to it ends too.", func() {
						k.do(who+" is no longer a member", func(ctx context.Context, c *client.Client) error { return c.TakeRole(ctx, m.Assignment.ID) }, again)
					})
				})
			})
		}
	})
	who, role := ui.NewSignal(""), ui.NewSignal(1)
	ui.Text("Add someone").Style(section)
	ids := func() (out []string) {
		for _, v := range people.list.Get() {
			out = append(out, v.ID)
		}
		return out
	}
	ui.Field("Who", func() {
		oneOf(who, ids, func(id string) string {
			if v := pick(people.list.Get(), account, id); v != nil {
				return called(*v)
			}
			return ""
		})
	})
	people.failed()
	ui.Field("Role", func() { ui.Segmented(role, "Owner", "Member", "Viewer") })
	ui.DynamicOn(role.Get, func(i int) {
		ui.Text([...]string{"Changes everything in the project, and makes and deletes its namespaces.", "Changes everything in the namespaces of the project, and opens terminals.", "Only looks."}[i]).Style(muted)
	})
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Close").OnClick(shut)
		ui.PrimaryButton("Add").Disabled(func() bool { return who.Get() == "" }).OnClick(func() {
			user, r := who.Peek(), client.ProjectRoles[role.Peek()]
			who.Set("")
			k.do("The role is given", func(ctx context.Context, c *client.Client) error {
				return c.GiveRole(ctx, user, r.ID, client.OneProject, p.ID)
			}, again)
		})
	})
}

// podLevels say what the pods of a namespace may have.
var podLevels = []struct{ id, name string }{{"", "Not set"}, {"privileged", "Any rights, also over their node"}, {"baseline", "No dangerous rights"}, {"restricted", "Only what every pod needs"}}

func levelNames() (out []string) {
	for _, l := range podLevels {
		out = append(out, l.name)
	}
	return out
}

func levelOf(name string) string { return podLevels[slices.Index(levelNames(), name)].id }

func (k *kubeView) spaces() {
	type space struct {
		client.KubeObject
		project string
	}
	projects := ui.NewSignalFunc([]client.KubeProject(nil), nil)
	c := ui.Current()
	l := load(k.a, 0, func(ctx context.Context, on *client.Client) ([]space, error) {
		all, _, err := on.Objects(ctx, k.id, "namespace", "")
		if err != nil {
			return nil, err
		}
		p, err := on.KubeProjects(ctx, k.id)
		c.Post(func() { projects.Set(p.Projects) })
		var out []space
		for _, o := range all {
			in := "–"
			for _, one := range p.Projects {
				if slices.Contains(one.Namespaces, o.Name) {
					in = one.Name
				}
			}
			out = append(out, space{o, in})
		}
		return out, err
	})
	again := func() {
		l.again()
		k.names.again()
	}
	name := func(v space) string { return v.Name }
	chosen, making, editing, sure := ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal[*client.KubeSpace](nil), ui.NewSignal[*typed](nil)
	// read is for what needs the whole namespace first.
	read := func(then func(client.KubeSpace)) {
		name, on := chosen.Peek(), k.a.client
		var v client.KubeSpace
		k.a.work(func(ctx context.Context) (err error) { v, err = on.KubeSpace(ctx, k.id, name); return err }, func(err error) {
			switch {
			case client.SignedOut(err):
				k.a.leave(sessionOver)
			case err != nil:
				k.a.notify(err.Error())
			default:
				then(v)
			}
		})
	}
	none := func() bool { return pick(l.list.Get(), name, chosen.Get()) == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Button("New namespace").OnClick(func() { making.Set(true) })
		ui.Button("Change").Disabled(none).OnClick(func() { read(func(v client.KubeSpace) { editing.Set(&v) }) })
		ui.Button("Delete the namespace").Disabled(none).OnClick(func() {
			read(func(v client.KubeSpace) {
				if v.Protected {
					k.a.notify("“" + v.Name + "” belongs to the system and cannot be deleted.")
					return
				}
				sure.Set(&typed{"Delete the namespace “" + v.Name + "”?", lostWith(v), v.Name, "Delete it", func() {
					k.part("“"+v.Name+"” is being deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteSpace(ctx, k.id, v.Name) }, again)
				}})
			})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(again)
	})
	l.shows("No namespaces.")
	ui.Table(l.list, name, []ui.TableColumn{{Title: "Namespace", MinWidth: 170}, {Title: "Project", MinWidth: 130}, {Title: "State", Width: 100}, {Title: "Processors", MinWidth: 110}, {Title: "Memory", MinWidth: 110}, {Title: "Pods", Width: 90}, {Title: "Age", Width: 80}}, func(v space, col int) {
		of := func(key string) string {
			return cmp.Or(strings.Replace(v.Summary[key+"Text"], "/", " of ", 1), "no limit")
		}
		ui.Text([...]string{v.Name, v.project, words(v.Summary["phase"]), of("quotaCpu"), of("quotaMemory"), of("quotaPods"), age(v.Created)}[col]).Style(single)
	}).Select(chosen).RowLabel(name).Label("Namespaces").Style(s.Grow(1))
	k.a.typing(sure)
	ui.Dialog(making, func(panel ui.Element) {
		panel.Label("New namespace").Style(s.Width(480))
		label, in, level := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(podLevels[2].name)
		names := map[string]string{"": "None"}
		ids := []string{""}
		for _, p := range projects.Peek() {
			ids, names[p.ID] = append(ids, p.ID), p.Name
		}
		ui.Text("New namespace").Style(title)
		ui.Field("Name", func() { ui.TextInput(label).Placeholder("shop-test").Focus() }).Description("Small letters, digits and hyphens.")
		ui.Field("Project", func() {
			ui.SelectNamed(in, ids, func(id string) string { return names[id] }).Style(s.Width(s.Fill))
		})
		ui.Field("Its pods may have", func() { ui.Select(level, levelNames()).Style(s.Width(s.Fill)) })
		ui.Text("Limits").Style(section)
		read := limiting(nil)
		ui.Text("Without limits here, it gets those of its project.").Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { making.Set(false) })
			ui.PrimaryButton("Make it").Disabled(func() bool {
				_, ok := read((*ui.Signal[string]).Get)
				return !ok || strings.TrimSpace(label.Get()) == ""
			}).OnClick(func() {
				n := client.NewSpace{Name: strings.TrimSpace(label.Peek()), Project: in.Peek(), Level: levelOf(level.Peek())}
				n.Quota, _ = read((*ui.Signal[string]).Peek)
				making.Set(false)
				k.part("“"+n.Name+"” is there", func(ctx context.Context, c *client.Client) error { return c.AddSpace(ctx, k.id, n) }, again)
			})
		})
	})
	ui.DialogFor(editing, func(v *client.KubeSpace, panel ui.Element) {
		panel.Label("Change a namespace").Style(s.Width(560))
		at := max(0, slices.IndexFunc(podLevels, func(l struct{ id, name string }) bool { return l.id == v.Level }))
		level, labels := ui.NewSignal(podLevels[at].name), ui.NewSignal(labelLines(v.Labels))
		ui.Text("Change “" + v.Name + "”").Style(title)
		if v.Project != nil {
			fact("Project", v.Project.Name)
		}
		if v.Contents != nil {
			fact("What is in it", within(*v))
		}
		ui.Field("Its pods may have", func() { ui.Select(level, levelNames()).Style(s.Width(s.Fill)) })
		ui.Text("Limits").Style(section)
		read := limiting(v.Quota)
		if len(v.OtherQuotas) > 0 {
			ui.Text("Someone else set limits too: " + strings.Join(v.OtherQuotas, ", ") + ". They stay.").Style(muted)
		}
		ui.Field("Labels", func() { ui.TextArea(labels).Placeholder("team=web").Style(mono, s.Height(80), s.Width(s.Fill)) }).Description("One on each line, as name=value.")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { editing.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool {
				_, ok := read((*ui.Signal[string]).Get)
				_, right := readLabels(labels.Get())
				return !ok || !right
			}).OnClick(func() {
				next := *v
				next.Level = levelOf(level.Peek())
				next.Quota, _ = read((*ui.Signal[string]).Peek)
				next.Labels, _ = readLabels(labels.Peek())
				editing.Set(nil)
				k.do("“"+next.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.ChangeSpace(ctx, k.id, next) }, again)
			})
		})
	})
}

// labelLines writes labels one below the other, and readLabels reads them.
func labelLines(m map[string]string) string {
	var out []string
	for _, key := range slices.Sorted(maps.Keys(m)) {
		out = append(out, key+"="+m[key])
	}
	return strings.Join(out, "\n")
}

func readLabels(text string) (map[string]string, bool) {
	out := map[string]string{}
	for one := range strings.Lines(text) {
		if one = strings.TrimSpace(one); one == "" {
			continue
		}
		key, value, ok := strings.Cut(one, "=")
		if key = strings.TrimSpace(key); !ok || key == "" {
			return nil, false
		}
		out[key] = strings.TrimSpace(value)
	}
	return out, true
}

// within counts what is in a namespace.
func within(v client.KubeSpace) string {
	var out []string
	c := v.Contents
	for _, n := range []struct {
		n    int
		what string
	}{{c.Pods, "pod"}, {c.Deployments, "deployment"}, {c.StatefulSets, "stateful set"}, {c.DaemonSets, "daemon set"}, {c.Services, "service"}, {c.Volumes, "volume"}} {
		if n.n > 0 {
			out = append(out, many(n.n, n.what))
		}
	}
	return cmp.Or(strings.Join(out, ", "), "nothing")
}

// lostWith says what goes with a namespace.
func lostWith(v client.KubeSpace) string {
	text := "Everything in it is gone for good, with the data of its volumes. "
	if v.Contents != nil {
		text += "It has " + within(v) + ". "
	} else {
		text += "What is in it could not be counted. "
	}
	if len(v.Releases) > 0 {
		text += "Helm installed “" + strings.Join(v.Releases, "”, “") + "” there. "
	}
	if v.GitOps != "" {
		text += "GitOps keeps it, and can make it again, but without the data. "
	}
	return strings.TrimSpace(text)
}
