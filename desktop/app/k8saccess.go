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

// kubectl shows both ways to use kubectl on the cluster.
func (k *kubeView) kubectl() {
	way := ui.NewSignal(0)
	ui.Row().Style(bar).Children(func() { ui.Segmented(way, "Through ProxCenter", "Straight to the cluster", "Ended sessions") })
	ui.DynamicOn(way.Get, func(i int) {
		switch i {
		case 0:
			k.way(client.Through, "kubectl talks to ProxCenter, which passes it on. Every call is logged, and only ProxCenter has to reach the cluster.")
		case 1:
			k.way(client.Direct, "kubectl talks to the cluster itself, with an account of your own there. Your computer has to reach the cluster.")
		default:
			k.sessions()
		}
	})
}

var kubectlRoles = map[string]string{"cluster-admin": "everything", "admin": "manage", "edit": "change", "view": "look"}

// kubectlRights writes what kubectl may do.
func kubectlRights(g client.KubectlRights) string {
	if g.Cluster != "" {
		return named(kubectlRoles, g.Cluster) + " in the whole cluster"
	}
	var out []string
	for _, ns := range slices.Sorted(maps.Keys(g.Namespaces)) {
		out = append(out, named(kubectlRoles, g.Namespaces[ns])+" in "+ns)
	}
	return cmp.Or(strings.Join(out, ", "), "nothing")
}

func (k *kubeView) way(way, about string) {
	l := just(k.a, 0, func(ctx context.Context, c *client.Client) (client.Kubectl, error) { return c.Kubectl(ctx, k.id, way) })
	asking, setting, holding := ui.NewSignal(false), ui.NewSignal(false), ui.NewSignal(false)
	got, q := ui.NewSignal[*client.KubectlConfig](nil), questions()
	manages := func() bool { return l.now().CanManage }
	end := func(user, whose string) {
		q.ask("End the kubectl access"+whose+"?", "The kubeconfig stops working at once. A new one can be made at any time.", func() {
			k.do("The access has ended", func(ctx context.Context, c *client.Client) error { return c.EndKubectl(ctx, k.id, way, user) }, l.again)
		})
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Get a kubeconfig").Disabled(func() bool {
			v := l.now()
			return !v.Enabled || !v.Factor || v.Limit == "none" || way == client.Through && !v.HTTPS
		}).OnClick(func() { asking.Set(true) })
		ui.Button("End my access").Disabled(func() bool { return l.now().Access == nil }).OnClick(func() { end("", "") })
		ui.Box().Style(push)
		ui.Show(manages, func() {
			ui.Row().Style(s.Gap(8)).Children(func() {
				ui.Button("Limits of people").OnClick(func() { holding.Set(true) })
				ui.Button("Settings").OnClick(func() { setting.Set(true) })
			})
		})
		ui.Button("Refresh").OnClick(l.again)
	})
	l.failed()
	ui.Text(about).Style(muted, s.Padding(0, 12, 8))
	ui.DynamicOn(func() string { return fmt.Sprintf("%d %+v %+v", len(l.list.Get()), l.now(), l.now().Access) }, func(string) {
		if len(l.list.Peek()) == 0 {
			return
		}
		v := l.list.Peek()[0]
		ui.Column().Style(s.Padding(0, 12, 8), s.Gap(4), s.Align(s.Stretch)).Children(func() {
			switch {
			case !v.Enabled:
				ui.Text("This is switched off for this cluster.")
			case way == client.Through && !v.HTTPS:
				ui.Text("The server needs an address with https before it can pass on kubectl.").Style(warning)
			case !v.Factor:
				ui.Text("Set up a second factor for your account first. The web interface has it under your profile.").Style(warning)
			case v.Limit == "none":
				ui.Text("An administrator does not let you use kubectl here.").Style(warning)
			}
			fact("Your rights", kubectlRights(v.Grants))
			switch {
			case v.Access != nil:
				fact("Your access", "ends on "+clock(v.Access.Ends))
			case v.Enabled:
				fact("Your access", "none. A new one lasts "+many(v.Hours, "hour")+".")
			}
		})
	})
	ui.DynamicOn(manages, func(may bool) {
		if !may {
			return
		}
		rows := ui.NewMemoFunc(func() []client.KubectlPass { return l.now().Accesses }, nil)
		chosen := ui.NewSignal("")
		user := func(v client.KubectlPass) string { return v.User }
		current := func() *client.KubectlPass { return pick(rows.Get(), user, chosen.Get()) }
		ui.Row().Style(bar).Children(func() {
			ui.Text("Everyone with access").Style(s.FontWeight(s.Bold), push)
			ui.Button("End this access").Disabled(func() bool { return current() == nil }).OnClick(func() {
				if v := ui.Untrack(current); v != nil {
					end(v.User, " of "+v.Email)
				}
			})
		})
		ui.Table(rows, user, []ui.TableColumn{{Title: "User", MinWidth: 200}, {Title: "Since", Width: 150}, {Title: "Ends", Width: 150}, {Title: "Last used", Width: 150}, {Title: "State", MinWidth: 190}}, func(v client.KubectlPass, col int) {
			used, state := "–", "works"
			if v.LastUsed != nil {
				used = clock(*v.LastUsed)
			}
			switch v.State {
			case "sync_pending":
				state = "the cluster lacks a change"
			case "revoke_pending":
				state = "ends when the cluster answers"
			}
			ui.Text([...]string{v.Email, clock(v.Issued), clock(v.Ends), used, state}[col]).Style(single)
		}).Select(chosen).RowLabel(func(v client.KubectlPass) string { return v.Email }).Label("Everyone with access").Style(s.Grow(1))
	})
	k.confirming(way, asking, got, l)
	k.a.kubeconfig(got)
	k.settings(way, setting, l)
	k.limited(holding, l.again)
}

// confirming asks who is there before a kubeconfig is made.
func (k *kubeView) confirming(way string, opened *ui.Signal[bool], got *ui.Signal[*client.KubectlConfig], l *loaded[client.Kubectl]) {
	ui.Dialog(opened, func(panel ui.Element) {
		panel.Label("Get a kubeconfig").Style(s.Width(400))
		v := ui.Untrack(l.now)
		password, code, said, busy := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(false)
		ready := func(get getter) bool {
			return strings.TrimSpace(get(code)) != "" && (!v.Password || get(password) != "")
		}
		ask := func() {
			if busy.Peek() || !ready((*ui.Signal[string]).Peek) {
				return
			}
			busy.Set(true)
			said.Set("")
			c, secret, digits := k.a.client, password.Peek(), code.Peek()
			var config client.KubectlConfig
			k.a.work(func(ctx context.Context) (err error) {
				config, err = c.AskKubectl(ctx, k.id, way, secret, digits)
				return err
			}, func(err error) {
				busy.Set(false)
				switch {
				case client.SignedOut(err):
					k.a.leave(sessionOver)
				case err != nil:
					code.Set("")
					said.Set(err.Error())
				default:
					opened.Set(false)
					got.Set(&config)
					l.again()
				}
			})
		}
		ui.Text("Get a kubeconfig").Style(title)
		if v.Access != nil {
			ui.Text("The one you have stops working.").Style(warning)
		}
		if v.Password {
			ui.Field("Your password", func() { ui.TextInput(password).Password(true).OnSubmit(ask).Focus() })
		}
		ui.Field("Code of your second factor", func() { ui.TextInput(code).Placeholder("123456").OnSubmit(ask) })
		ui.Show(func() bool { return said.Get() != "" }, func() { ui.Text(said).Style(warning) })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(false) })
			ui.PrimaryButton("Get it").Disabled(func() bool { return busy.Get() || !ready((*ui.Signal[string]).Get) }).OnClick(ask)
		})
	})
}

// kubeconfig shows a new kubeconfig, this one time. It is forgotten when the
// dialog closes.
func (a *App) kubeconfig(got *ui.Signal[*client.KubectlConfig]) {
	ui.DialogFor(got, func(v *client.KubectlConfig, panel ui.Element) {
		panel.Label("Your kubeconfig").Style(s.Width(620), s.MaxWidth(620))
		ui.Text("Your kubeconfig for “" + v.Name + "”").Style(title)
		ui.Text("It is shown only now. Whoever has it acts as you in the cluster until " + clock(v.Ends) + ".").Style(warning)
		ui.ScrollView().Style(s.Width(s.Fill), s.Height(260), paper).Children(func() { ui.Text(v.Text).Style(mono).Label("Text of the kubeconfig") })
		ui.Text("Save it as a file, and name the file in KUBECONFIG or with --kubeconfig.").Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Copy").OnClick(a.copies(v.Text, "The kubeconfig is copied"))
			ui.Button("Save as a file").OnClick(func() {
				name, text, saved := strings.ReplaceAll(v.Name, "/", "-")+"-kubeconfig.yaml", []byte(v.Text), false
				a.work(func(context.Context) (err error) { saved, err = a.host.SaveFile(name, text); return err }, func(err error) {
					switch {
					case err != nil:
						a.notify("The file could not be written: " + err.Error())
					case saved:
						a.notify("The kubeconfig is saved")
					}
				})
			})
			ui.PrimaryButton("Close").OnClick(func() { got.Set(nil) })
		})
	})
}

// upTo reads a number from 1 to most, or returns 0.
func upTo(most int, text string) int {
	n, err := strconv.Atoi(strings.TrimSpace(text))
	if err != nil || n < 1 || n > most {
		return 0
	}
	return n
}

func (k *kubeView) settings(way string, opened *ui.Signal[bool], l *loaded[client.Kubectl]) {
	ui.Dialog(opened, func(panel ui.Element) {
		panel.Label("Settings of kubectl access").Style(s.Width(440))
		v := ui.Untrack(l.now)
		on, hours, days := ui.NewSignal(v.Enabled), ui.NewSignal(itoa(v.Hours)), ui.NewSignal(itoa(max(1, v.Days)))
		ui.Text("Settings of kubectl access").Style(title)
		ui.Checkbox(on, "People can use kubectl this way")
		if n := len(v.Accesses); v.Enabled && n > 0 {
			ui.Show(func() bool { return !on.Get() }, func() { ui.Text("The access of " + many(n, "user") + " ends at once.").Style(warning) })
		}
		ui.Field("Hours an access lasts", func() { ui.TextInput(hours) }).Description("From 1 to 24.")
		if way == client.Through {
			ui.Field("Days ended sessions stay listed", func() { ui.TextInput(days) }).Description("From 1 to 365.")
		}
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(false) })
			ui.PrimaryButton("Save").Disabled(func() bool { return upTo(24, hours.Get()) == 0 || upTo(365, days.Get()) == 0 }).OnClick(func() {
				on, hours, days := on.Peek(), upTo(24, hours.Peek()), upTo(365, days.Peek())
				opened.Set(false)
				k.do("The settings are saved", func(ctx context.Context, c *client.Client) error {
					return c.SetKubectl(ctx, k.id, way, on, hours, days)
				}, l.again)
			})
		})
	})
}

// limited holds single people to less than their roles allow.
func (k *kubeView) limited(opened *ui.Signal[bool], done func()) {
	ui.Dialog(opened, func(panel ui.Element) {
		panel.Label("Limits of people").Style(s.Width(500))
		type both struct {
			limits []client.KubectlLimit
			people []client.Person
		}
		l := just(k.a, 0, func(ctx context.Context, c *client.Client) (v both, err error) {
			v.limits, v.people, err = c.KubectlLimits(ctx, k.id)
			return v, err
		})
		set := func(user, limit, text string) {
			k.do(text, func(ctx context.Context, c *client.Client) error { return c.LimitKubectl(ctx, k.id, user, limit) }, func() {
				l.again()
				done()
			})
		}
		ui.Text("Limits of people").Style(title)
		ui.Text("A limit holds someone to less than their roles allow, for both ways to use kubectl.").Style(muted)
		l.failed()
		ui.DynamicOn(func() string { return fmt.Sprint(l.list.Get()) }, func(string) {
			v := ui.Untrack(l.now)
			for _, one := range v.limits {
				ui.Row().Style(s.Width(s.Fill), s.Gap(12), s.Align(s.Center)).Children(func() {
					ui.Text(one.Email).Style(s.Width(200), single)
					ui.Text(map[string]string{"read": "Only looks", "none": "No kubectl"}[one.Limit]).Style(push)
					ui.Button("Remove the limit").Label("Remove the limit of " + one.Email).OnClick(func() { set(one.User, "", one.Email+" has no limit any more") })
				})
			}
			var names []string
			for _, p := range v.people {
				names = append(names, p.Email)
			}
			who, what := ui.NewSignal(""), ui.NewSignal(0)
			ui.Field("Who", func() { oneOf(who, func() []string { return names }, itself) })
			ui.Field("Limit", func() { ui.Segmented(what, "Only looks", "No kubectl") })
			ui.Text("Without kubectl, the access someone has ends at once.").Style(muted)
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Close").OnClick(func() { opened.Set(false) })
				ui.PrimaryButton("Set the limit").Disabled(func() bool { return who.Get() == "" }).OnClick(func() {
					p := v.people[slices.Index(names, who.Peek())]
					set(p.ID, [...]string{"read", "none"}[what.Peek()], p.Email+" is limited")
				})
			})
		})
	})
}

var endings = map[string]string{"revoked by its user": "its user ended it", "revoked by an administrator": "an administrator ended it"}

func (k *kubeView) sessions() {
	l := load(k.a, 0, func(ctx context.Context, c *client.Client) ([]client.KubectlSession, error) {
		return c.KubectlSessions(ctx, k.id)
	})
	ui.Row().Style(bar).Children(func() {
		ui.Text("Accesses through ProxCenter that ended. What they did is in the audit log.").Style(muted, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("None has ended yet.")
	ui.Table(l.list, func(v client.KubectlSession) string { return v.ID }, []ui.TableColumn{{Title: "User", MinWidth: 180}, {Title: "Since", Width: 145}, {Title: "Last call", Width: 145}, {Title: "Calls", Width: 70, Align: s.End}, {Title: "From", Width: 120}, {Title: "Ended because", MinWidth: 180}}, func(v client.KubectlSession, col int) {
		last := "never"
		if v.Last != nil {
			last = clock(*v.Last)
		}
		why := cmp.Or(named(endings, v.Reason), "its time was over")
		ui.Text([...]string{v.Email, clock(v.Issued), last, itoa(v.Calls), cmp.Or(v.IP, "–"), why}[col]).Style(single).Tooltip(why)
	}).RowLabel(func(v client.KubectlSession) string { return v.Email }).Label("Ended sessions").Style(s.Grow(1))
}
