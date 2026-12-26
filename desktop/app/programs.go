package app

import (
	"context"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// programs is the page about accounts for programs, which use tokens.
func (a *App) programs() {
	const roles, tokens = "roles", "tokens"
	opened := ui.NewSignal("")
	var who client.Program
	back := func() { opened.Set("") }
	open := func(what string) func(client.Program) {
		return func(v client.Program) {
			who = v
			opened.Set(what)
		}
	}
	ui.DynamicOn(opened.Get, func(what string) {
		switch what {
		case roles:
			a.roles(client.Account{ID: who.ID, Name: who.Name}, back)
		case tokens:
			a.tokens(who, back)
		default:
			a.programList(open(roles), open(tokens))
		}
	})
}

func (a *App) programList(roles, tokens func(client.Program)) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Program, error) { return c.Programs(ctx) })
	q := questions()
	chosen, adding := ui.NewSignal(""), ui.NewSignal(false)
	id := func(v client.Program) string { return v.ID }
	current := ui.NewMemoFunc(func() *client.Program { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	enable := func(v client.Program, on bool) {
		done := " is disabled"
		if on {
			done = " is enabled"
		}
		a.change(v.Name+done, func(ctx context.Context, c *client.Client) error { return c.EnableProgram(ctx, v.ID, on) }, l.again)
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text("Programs").Style(title)
		ui.Text("Accounts for scripts and other programs. They use tokens and cannot sign in here.").Style(muted, push, single)
		ui.Button("Add a program").OnClick(func() { adding.Set(true) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		for _, b := range []struct {
			label string
			may   func(client.Program) bool
			do    func(client.Program)
		}{
			{"Tokens", func(client.Program) bool { return true }, tokens},
			{"Roles", func(client.Program) bool { return true }, roles},
			{"Enable", func(v client.Program) bool { return !v.On }, func(v client.Program) { enable(v, true) }},
			{"Disable", func(v client.Program) bool { return v.On }, func(v client.Program) {
				q.ask("Disable “"+v.Name+"”?", "None of its tokens work until you enable it again.", func() { enable(v, false) })
			}},
			{"Delete", func(client.Program) bool { return true }, func(v client.Program) {
				q.ask("Delete “"+v.Name+"”?", "The account, its roles and its tokens are gone for good. Programs that use them stop working.", func() {
					a.change(v.Name+" is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteProgram(ctx, v.ID) }, l.again)
				})
			}},
		} {
			ui.Button(b.label).Disabled(func() bool { v := current.Get(); return v == nil || !b.may(*v) }).OnClick(func() {
				if v := current.Peek(); v != nil {
					b.do(*v)
				}
			})
		}
	})
	l.shows("No program has an account.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 150}, {Title: "What for", MinWidth: 180}, {Title: "Roles", MinWidth: 150}, {Title: "Tokens", Width: 70, Align: s.End}, {Title: "Enabled", Width: 80}, {Title: "Last used", Width: 140}}, func(v client.Program, col int) {
		var names []string
		for _, r := range v.Roles {
			names = append(names, r.Name)
		}
		on := "no"
		if v.On {
			on = "yes"
		}
		ui.Text([...]string{v.Name, v.About, strings.Join(names, ", "), itoa(v.Tokens), on, whenever(v.Last, "never")}[col]).Style(single)
	}).Select(chosen).OnActivate(tokens).RowLabel(func(v client.Program) string { return v.Name }).Label("Programs").Style(s.Grow(1))

	ui.Dialog(adding, func(panel ui.Element) {
		panel.Label("Add a program").Style(s.Width(400))
		name, about := ui.NewSignal(""), ui.NewSignal("")
		add := func() {
			name, about := strings.TrimSpace(name.Peek()), strings.TrimSpace(about.Peek())
			if name == "" {
				return
			}
			adding.Set(false)
			a.change(name+" is added and has no roles yet", func(ctx context.Context, c *client.Client) error { return c.AddProgram(ctx, name, about) }, l.again)
		}
		ui.Text("Add a program").Style(title)
		ui.Field("Name", func() { ui.TextInput(name).OnSubmit(add).Focus() })
		ui.Field("What is it for?", func() { ui.TextInput(about).OnSubmit(add) })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { adding.Set(false) })
			ui.PrimaryButton("Add").Disabled(func() bool { return strings.TrimSpace(name.Get()) == "" }).OnClick(add)
		})
	})
}

func whenever(at *time.Time, none string) string {
	if at == nil {
		return none
	}
	return clock(*at)
}

// lifetimes are how long a new token can work, in days.
var lifetimes = []int{30, 90, 365, 0}

func (a *App) tokens(p client.Program, back func()) {
	forAgents := ui.NewSignal[*client.Token](nil)
	ui.DynamicOn(forAgents.Get, func(v *client.Token) {
		if v != nil {
			a.agents(*v, func() { forAgents.Set(nil) })
			return
		}
		a.tokenList(p, func(v client.Token) { forAgents.Set(&v) }, back)
	})
}

func (a *App) tokenList(p client.Program, agents func(client.Token), back func()) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Token, error) { return c.Tokens(ctx, p.ID) })
	q := questions()
	chosen, making := ui.NewSignal(""), ui.NewSignal(false)
	secret := ui.NewSignal("") // a token, only while its dialog is open
	id := func(v client.Token) string { return v.ID }
	current := ui.NewMemoFunc(func() *client.Token { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	get := func(f func(context.Context, *client.Client) (string, error)) {
		c, made := a.client, ""
		a.work(func(ctx context.Context) (err error) { made, err = f(ctx, c); return err }, func(err error) {
			if err != nil {
				a.notify(err.Error())
				return
			}
			secret.Set(made)
			l.again()
		})
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(p.Name).Style(title, push)
		ui.Button("Make a token").OnClick(func() { making.Set(true) })
		ui.Button("AI agents").Disabled(none).OnClick(func() { agents(*current.Peek()) })
		ui.Button("Replace").Disabled(none).OnClick(func() {
			if v := current.Peek(); v != nil {
				one := *v
				q.ask("Replace the token “"+one.Name+"”?", "The old one stops working at once. You get a new one with the same rights.", func() {
					get(func(ctx context.Context, c *client.Client) (string, error) { return c.RotateToken(ctx, p.ID, one.ID) })
				})
			}
		})
		ui.Button("Delete").Disabled(none).OnClick(func() {
			if v := current.Peek(); v != nil {
				one := *v
				q.ask("Delete the token “"+one.Name+"”?", "Programs that use it stop working at once.", func() {
					a.change("The token is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteToken(ctx, p.ID, one.ID) }, l.again)
				})
			}
		})
	})
	l.shows("No tokens.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 130}, {Title: "Starts with", Width: 130}, {Title: "Allows", MinWidth: 240}, {Title: "Ends", Width: 140}, {Title: "Last used", Width: 140}}, func(v client.Token, col int) {
		var allows []string
		for _, one := range v.Scopes {
			allows = append(allows, scopeText(one))
		}
		ui.Text([...]string{v.Name, v.Prefix, strings.Join(allows, ", "), whenever(v.Expires, "never"), whenever(v.Last, "never")}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v client.Token) string { return v.Name }).Label("Tokens").Style(s.Grow(1))

	ui.Dialog(making, func(panel ui.Element) {
		panel.Label("Make a token").Style(s.Width(440))
		name, life := ui.NewSignal(""), ui.NewSignal(1)
		picked := ui.NewSignal(",") // scopes, each with commas around it
		scopes := load(a, 0, func(ctx context.Context, c *client.Client) ([]string, error) { return c.Scopes(ctx, p.ID) })
		ui.Text("Make a token").Style(title)
		ui.Field("Name of the token", func() { ui.TextInput(name).Focus() })
		ui.Text("It allows").Style(muted)
		scopes.shows("This program has no rights yet. Give it a role first.")
		ui.ScrollView().Style(s.Height(220), s.Width(s.Fill)).Children(func() {
			ui.For(scopes.list, func(v string) string { return v }, func(v string) {
				on := ui.NewSignal(false)
				ui.Watch(on.Get, func(is, _ bool) {
					rest := strings.Replace(picked.Peek(), ","+v+",", ",", 1)
					if is {
						rest += v + ","
					}
					picked.Set(rest)
				})
				ui.Checkbox(on, scopeText(v))
			})
		})
		ui.Text("It works for").Style(muted)
		ui.Segmented(life, "30 days", "90 days", "A year", "Always")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { making.Set(false) })
			ui.PrimaryButton("Make it").Disabled(func() bool { return strings.TrimSpace(name.Get()) == "" || picked.Get() == "," }).OnClick(func() {
				name, allowed, days := strings.TrimSpace(name.Peek()), strings.Split(strings.Trim(picked.Peek(), ","), ","), lifetimes[life.Peek()]
				making.Set(false)
				get(func(ctx context.Context, c *client.Client) (string, error) {
					return c.AddToken(ctx, p.ID, name, allowed, days)
				})
			})
		})
	})
	ui.DialogFor(secret, func(text string, panel ui.Element) {
		panel.Label("The token").Style(s.Width(520))
		ui.Text("The token").Style(title)
		ui.Text("It is shown only now. Whoever has it can do what it allows.").Style(warning)
		ui.Text(text).Selectable().Label("The token itself")
		ui.Row().Style(buttons).Children(func() {
			ui.PrimaryButton("I have kept it").OnClick(func() { secret.Set("") })
		})
	})
}

// scopeText makes "vms:read" easier to read.
func scopeText(scope string) string { return strings.ReplaceAll(scope, ":", ": ") }
