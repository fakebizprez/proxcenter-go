package app

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

func called(v client.Account) string { return cmp.Or(v.Name, v.Email) }

func (a *App) users() {
	opened := ui.NewSignal("") // whose roles show
	var who client.Account
	ui.DynamicOn(opened.Get, func(id string) {
		switch id {
		case "":
			a.accounts(func(v client.Account) {
				who = v
				opened.Set(v.ID)
			}, func() { opened.Set("sessions") }, func() { opened.Set("invites") })
		case "sessions":
			a.signedIn(func() { opened.Set("") })
		case "invites":
			a.invites(func() { opened.Set("") })
		default:
			a.roles(who, func() { opened.Set("") })
		}
	})
}

func (a *App) accounts(open func(client.Account), sessions, invites func()) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Account, error) { return c.Accounts(ctx) })
	q := questions()
	chosen, adding, password, demanding := ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal(client.Account{}), ui.NewSignal(client.Account{})
	id := func(v client.Account) string { return v.ID }
	current := ui.NewMemoFunc(func() *client.Account { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	me := a.user.Peek().ID
	ui.Row().Style(bar).Children(func() {
		ui.Text("Users").Style(title)
		ui.Box().Style(push)
		ui.Button("Who is signed in").OnClick(sessions)
		ui.Button("Invitations").OnClick(invites)
		ui.Button("Add a user").OnClick(func() { adding.Set(true) })
		ui.Button("Refresh").OnClick(l.again)
	})
	do := func(done string, f func(context.Context, *client.Client, string) error) func(client.Account) {
		return func(v client.Account) {
			a.change(called(v)+" "+done, func(ctx context.Context, c *client.Client) error { return f(ctx, c, v.ID) }, l.again)
		}
	}
	ask := func(title, detail string, then func(client.Account)) func(client.Account) {
		return func(v client.Account) {
			q.ask(strings.ReplaceAll(title, "%", "“"+called(v)+"”"), detail, func() { then(v) })
		}
	}
	other := func(v client.Account) bool { return v.ID != me }
	ui.Row().Style(bar, s.Wrap(true)).Children(func() {
		for _, b := range []struct {
			label string
			may   func(client.Account) bool
			do    func(client.Account)
		}{
			{"Roles", func(client.Account) bool { return true }, open},
			{"Enable", func(v client.Account) bool { return !v.Enabled }, do("can sign in again", func(ctx context.Context, c *client.Client, id string) error { return c.EnableAccount(ctx, id, true) })},
			{"Disable", func(v client.Account) bool { return v.Enabled && other(v) }, ask("Disable %?", "They are signed out everywhere and cannot sign in until you enable them again.",
				do("is disabled", func(ctx context.Context, c *client.Client, id string) error { return c.EnableAccount(ctx, id, false) }))},
			{"Set password", func(v client.Account) bool { return v.Provider == "credentials" && other(v) }, password.Set},
			{"Sign out everywhere", func(v client.Account) bool { return v.Sessions > 0 && other(v) }, ask("Sign % out everywhere?", "They have to sign in again. Their kubectl access ends too.",
				do("is signed out", func(ctx context.Context, c *client.Client, id string) error { return c.EndSessions(ctx, id) }))},
			{"Demand second factor", func(v client.Account) bool { return !v.Factor && other(v) }, demanding.Set},
			{"Remove second factor", func(v client.Account) bool { return v.Factor && other(v) }, ask("Remove the second factor of %?", "Their password alone is then enough to sign in, until they set one up again.",
				do("has no second factor", func(ctx context.Context, c *client.Client, id string) error { return c.RemoveFactor(ctx, id) }))},
			{"Delete", other, ask("Delete %?", "The account and its roles are gone for good.",
				do("is deleted", func(ctx context.Context, c *client.Client, id string) error { return c.DeleteAccount(ctx, id) }))},
		} {
			ui.Button(b.label).Disabled(func() bool { v := current.Get(); return v == nil || !b.may(*v) }).OnClick(func() {
				if v := current.Peek(); v != nil {
					b.do(*v)
				}
			})
		}
	})
	l.shows("No users.")
	yes := map[bool]string{true: "yes", false: "no"}
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Email", MinWidth: 190}, {Title: "Name", MinWidth: 120}, {Title: "Can sign in", Width: 100}, {Title: "Second factor", Width: 110}, {Title: "Signed in with", Width: 120}, {Title: "Sessions", Width: 80, Align: s.End}, {Title: "Last sign-in", Width: 150}}, func(v client.Account, col int) {
		last := "never"
		if v.Last != nil {
			last = clock(*v.Last)
		}
		with := v.Provider
		if with == "credentials" {
			with = "password"
		}
		ui.Text([...]string{v.Email, v.Name, yes[v.Enabled], yes[v.Factor], with, itoa(v.Sessions), last}[col]).Style(single)
	}).Select(chosen).OnActivate(open).RowLabel(called).Label("Users").Style(s.Grow(1))

	ui.Dialog(adding, func(panel ui.Element) {
		panel.Label("Add a user").Style(s.Width(380))
		name, email, secret := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
		ready := func() bool { return email.Get() != "" && len(secret.Get()) >= leastPassword }
		add := func() {
			if email.Peek() == "" || len(secret.Peek()) < leastPassword {
				return
			}
			adding.Set(false)
			name, email, secret := name.Peek(), email.Peek(), secret.Peek()
			a.change(cmp.Or(name, email)+" is added and has no roles yet", func(ctx context.Context, c *client.Client) error {
				return c.AddAccount(ctx, name, email, secret)
			}, l.again)
		}
		ui.Text("Add a user").Style(title)
		ui.Field("Name", func() { ui.TextInput(name).OnSubmit(add).Focus() })
		ui.Field("Email", func() { ui.TextInput(email).OnSubmit(add) })
		ui.Field("Password", func() { ui.TextInput(secret).Password(true).OnSubmit(add) }).Description("At least 8 characters.")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { adding.Set(false) })
			ui.PrimaryButton("Add").Disabled(func() bool { return !ready() }).OnClick(add)
		})
	})
	ui.DialogFor(demanding, func(v client.Account, panel ui.Element) {
		panel.Label("Demand a second factor").Style(s.Width(420))
		ui.Text("Demand a second factor from " + called(v)).Style(title)
		ui.Text("They are signed out everywhere, and must set one up when they sign in again. You can also take back an earlier demand.")
		set := func(on bool, done string) func() {
			return func() {
				demanding.Set(client.Account{})
				do(done, func(ctx context.Context, c *client.Client, id string) error { return c.DemandFactor(ctx, id, on) })(v)
			}
		}
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { demanding.Set(client.Account{}) })
			ui.Button("Take it back").OnClick(set(false, "needs no second factor"))
			ui.PrimaryButton("Demand it").OnClick(set(true, "must set up a second factor"))
		})
	})
	ui.DialogFor(password, func(v client.Account, panel ui.Element) {
		panel.Label("Set password").Style(s.Width(380))
		secret := ui.NewSignal("")
		set := func() {
			if len(secret.Peek()) < leastPassword {
				return
			}
			text := secret.Peek()
			password.Set(client.Account{})
			do("has a new password", func(ctx context.Context, c *client.Client, id string) error { return c.SetPassword(ctx, id, text) })(v)
		}
		ui.Text("New password for " + called(v)).Style(title)
		ui.Field("New password", func() { ui.TextInput(secret).Password(true).OnSubmit(set).Focus() }).Description("At least 8 characters.")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { password.Set(client.Account{}) })
			ui.PrimaryButton("Set it").Disabled(func() bool { return len(secret.Get()) < leastPassword }).OnClick(set)
		})
	})
}

// signedIn lists the sessions of everyone.
func (a *App) signedIn(back func()) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.SignedIn, error) { return c.AllSessions(ctx) })
	id := func(v client.SignedIn) string { return v.ID }
	chosen, q := ui.NewSignal(""), questions()
	current := ui.NewMemoFunc(func() *client.SignedIn { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text("Who is signed in").Style(title, push)
		ui.Button("Sign out").Label("End the session").Disabled(func() bool { v := current.Get(); return v == nil || v.Here }).OnClick(func() {
			v := *current.Peek()
			q.ask("Sign “"+v.Email+"” out there?", "Only this session ends. Their personal kubectl access ends too.", func() {
				a.change("The session is over", func(ctx context.Context, c *client.Client) error { return c.EndAny(ctx, v.ID) }, l.again)
			})
		})
		ui.Button("Sign everyone out").OnClick(func() {
			q.ask("Sign everyone out?", "All sessions on this server end, also yours, and all personal kubectl access. Everyone has to sign in again.", func() {
				a.change("Everyone is signed out", func(ctx context.Context, c *client.Client) error { return c.EndAll(ctx) }, func() { a.leave("Everyone is signed out. Sign in again.") })
			})
		})
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("Nobody.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "User", MinWidth: 190}, {Title: "Tenant", Width: 130}, {Title: "With", MinWidth: 150}, {Title: "From", Width: 140}, {Title: "Since", Width: 150}, {Title: "Last seen", Width: 150}}, func(v client.SignedIn, col int) {
		with := strings.TrimSuffix(cmp.Or(v.Browser, "another program")+" on "+v.System, " on ")
		if v.Here {
			with = "this app"
		}
		ui.Text([...]string{v.Email, v.Tenant, with, v.IP, clock(v.Since), clock(v.Last)}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v client.SignedIn) string { return v.Email }).Label("Sessions").Style(s.Grow(1))
}

// leastPassword is how long the server wants a password to be.
const leastPassword = 8

// roles shows the roles of a user.
func (a *App) roles(v client.Account, back func()) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Assignment, error) {
		return c.Assignments(ctx, v.ID)
	})
	q := questions()
	chosen, giving := ui.NewSignal(""), ui.NewSignal(false)
	id := func(v client.Assignment) string { return v.ID }
	current := ui.NewMemoFunc(func() *client.Assignment { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	mine := v.ID == a.user.Peek().ID // the server refuses that too
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(called(v)).Style(title)
		ui.Text(v.Email).Style(muted, push, single)
		ui.Button("Give a role").Disabled(func() bool { return mine }).OnClick(func() { giving.Set(true) })
		ui.Button("Take away").Disabled(func() bool { return mine || current.Get() == nil }).OnClick(func() {
			if one := current.Peek(); one != nil {
				id, name := one.ID, one.Role.Name
				q.ask("Take “"+name+"” away from “"+called(v)+"”?", "They lose the rights of this role at once.", func() {
					a.change(called(v)+" no longer has “"+name+"”", func(ctx context.Context, c *client.Client) error { return c.TakeRole(ctx, id) }, l.again)
				})
			}
		})
	})
	l.shows("No roles, so no rights.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Role", MinWidth: 180}, {Title: "Holds", MinWidth: 200}, {Title: "Tenant", Width: 150}, {Title: "Until", Width: 150}}, func(v client.Assignment, col int) {
		if col == 1 { // the name of a cluster can come later
			ui.Text(func() string { return a.holds(v) }).Style(single)
			return
		}
		until := "–"
		if v.Until != nil {
			until = clock(*v.Until)
		}
		ui.Text([...]string{v.Role.Name, "", v.Tenant, until}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v client.Assignment) string { return v.Role.Name }).Label("Roles").Style(s.Grow(1))

	ui.Dialog(giving, func(panel ui.Element) {
		panel.Label("Give a role").Style(s.Width(460))
		role, where := ui.NewSignal(""), ui.NewSignal(client.Hold{Kind: client.AsRole})
		limited, until := ui.NewSignal(false), ui.NewSignal(time.Now().AddDate(0, 1, 0))
		all := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Role, error) {
			list, err := c.Roles(ctx)
			return slices.DeleteFunc(list, func(r client.Role) bool { return r.Audience == client.ForDesk }), err
		})
		ui.Text("Give a role").Style(title)
		all.shows("No roles.")
		ui.ScrollView().Style(s.Height(220), s.Width(s.Fill)).Children(func() {
			ui.RadioGroup(func() {
				ui.For(all.list, func(r client.Role) string { return r.ID }, func(r client.Role) { ui.Radio(role, r.ID, r.Name) })
			}).Label("Role")
		})
		a.place("It holds", where, client.Named{ID: client.AsRole, Name: "Where the role says"}, client.Named{ID: client.Everywhere, Name: "Everywhere"})
		ui.Checkbox(limited, "Only until a day")
		ui.Show(limited.Get, func() { ui.Field("Until", func() { ui.DateInput(until) }) })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { giving.Set(false) })
			ui.PrimaryButton("Give it").Disabled(func() bool { return role.Get() == "" || !placed(where.Get()) }).OnClick(func() {
				g := client.Grant{User: v.ID, Role: role.Peek(), Scope: where.Peek().Kind, Target: where.Peek().Target, Until: day(limited, until)}
				giving.Set(false)
				a.change(called(v)+" has the role", func(ctx context.Context, c *client.Client) error { return c.Give(ctx, g) }, l.again)
			})
		})
	})
}

// day is the end of the chosen day, or nil when there is no end.
func day(limited *ui.Signal[bool], on *ui.Signal[time.Time]) *time.Time {
	if !limited.Peek() {
		return nil
	}
	y, m, d := on.Peek().Date()
	return new(time.Date(y, m, d, 23, 59, 59, 0, time.Local))
}

func (a *App) holds(v client.Assignment) string {
	return a.where(client.Hold{Kind: v.Scope, Target: v.Target})
}
