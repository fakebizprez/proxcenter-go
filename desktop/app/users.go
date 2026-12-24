package app

import (
	"cmp"
	"context"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

func called(v client.Account) string { return cmp.Or(v.Name, v.Email) }

func (a *App) users() {
	opened := ui.NewSignal("") // whose roles show
	var who client.Account
	ui.DynamicOn(opened.Get, func(id string) {
		if id != "" {
			a.roles(who, func() { opened.Set("") })
		} else {
			a.accounts(func(v client.Account) {
				who = v
				opened.Set(v.ID)
			})
		}
	})
}

func (a *App) accounts(open func(client.Account)) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Account, error) { return c.Accounts(ctx) })
	q := questions()
	chosen, adding, password := ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal(client.Account{})
	id := func(v client.Account) string { return v.ID }
	current := ui.NewMemoFunc(func() *client.Account { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	me := a.user.Peek().ID
	ui.Row().Style(bar).Children(func() {
		ui.Text("Users").Style(title)
		ui.Box().Style(push)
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
	ui.Row().Style(bar).Children(func() {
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
		panel.Label("Give a role").Style(s.Width(420))
		role, where := ui.NewSignal(""), ui.NewSignal(client.AsRole)
		all := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Role, error) { return c.Roles(ctx) })
		ui.Text("Give a role").Style(title)
		all.shows("No roles.")
		ui.ScrollView().Style(s.Height(220), s.Width(s.Fill)).Children(func() {
			ui.RadioGroup(func() {
				ui.For(all.list, func(r client.Role) string { return r.ID }, func(r client.Role) { ui.Radio(role, r.ID, r.Name) })
			}).Label("Role")
		})
		ui.Text("It holds").Style(muted)
		ui.RadioGroup(func() {
			ui.Radio(where, client.AsRole, "Where the role says")
			ui.Radio(where, client.Everywhere, "Everywhere")
			if inv := a.inventory.Peek(); inv != nil {
				for _, c := range inv.Clusters {
					ui.Radio(where, c.ID, "In the cluster "+c.Name)
				}
			}
		}).Label("It holds")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { giving.Set(false) })
			ui.PrimaryButton("Give it").Disabled(func() bool { return role.Get() == "" }).OnClick(func() {
				role, scope, target := role.Peek(), where.Peek(), ""
				if scope != client.AsRole && scope != client.Everywhere {
					scope, target = client.OneCluster, scope
				}
				giving.Set(false)
				a.change(called(v)+" has the role", func(ctx context.Context, c *client.Client) error { return c.GiveRole(ctx, v.ID, role, scope, target) }, l.again)
			})
		})
	})
}

var scopeNames = map[string]string{
	"node": "On the node ", "vm": "For the guest ", "tag": "For guests tagged ", "pool": "In the pool ", "storage": "On the storage ", "k8s_cluster": "In the Kubernetes cluster ", "k8s_project": "In the Kubernetes project ",
}

// holds says where a role holds.
func (a *App) holds(v client.Assignment) string {
	switch v.Scope {
	case client.Everywhere:
		return "Everywhere"
	case client.AsRole:
		return "Where the role says"
	case client.OneCluster:
		if inv := a.inventory.Get(); inv != nil {
			for _, c := range inv.Clusters {
				if c.ID == v.Target {
					return "In the cluster " + c.Name
				}
			}
		}
		return "In the cluster " + v.Target
	}
	return cmp.Or(scopeNames[v.Scope], v.Scope+" ") + v.Target
}
