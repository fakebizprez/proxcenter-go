package app

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// kinds shows the roles there are, and who of the provider helps customers.
func (a *App) kinds() {
	editing := ui.NewSignal[*client.Role](nil)
	tab, ours := ui.NewSignal(0), ui.Untrack(a.ours)
	ui.DynamicOn(editing.Get, func(r *client.Role) {
		switch {
		case r != nil:
			a.defining(*r, func() { editing.Set(nil) })
		case ours:
			ui.Row().Style(bar).Children(func() { ui.Text("Roles and their rights").Style(title) })
			ui.Tabs(tab, "Roles", "Help desk").Style(s.Padding(0, 12))
			ui.TabPanels(tab, func() { a.roleList(editing.Set) }, a.helpers).Style(s.Grow(1), s.Align(s.Stretch))
		default:
			ui.Row().Style(bar).Children(func() { ui.Text("Roles and their rights").Style(title) })
			a.roleList(editing.Set)
		}
	})
}

// audiences are the words for who a role is for.
var audiences = map[string]string{"": "own", client.ForProvider: "own", client.ForDesk: "help desk", client.ForTenants: "customers"}

func (a *App) roleList(edit func(*client.Role)) {
	ours := ui.Untrack(a.ours)
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Role, error) { return c.Roles(ctx) })
	q := questions()
	chosen := ui.NewSignal("")
	id := func(r client.Role) string { return r.ID }
	current := ui.NewMemoFunc(func() *client.Role { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	fixed := func() bool { r := current.Get(); return r == nil || r.System }
	behind := func(r *client.Role) *client.Behind {
		if r == nil {
			return nil
		}
		return r.Behind(l.list.Get())
	}
	with := func(f func(client.Role)) func() {
		return func() {
			if r := current.Peek(); r != nil {
				f(*r)
			}
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("New role").OnClick(func() { edit(&client.Role{}) })
		ui.Button("Change").Disabled(fixed).OnClick(with(func(r client.Role) { edit(&r) }))
		ui.Button("Copy").Disabled(func() bool { return current.Get() == nil }).OnClick(with(func(r client.Role) {
			edit(&client.Role{Name: r.Name + " copy", Description: r.Description, Rights: r.Rights, Holds: r.Holds})
		}))
		ui.Button("Add new rights").Disabled(func() bool { return behind(current.Get()) == nil }).OnClick(with(func(r client.Role) {
			if b := ui.Untrack(func() *client.Behind { return behind(&r) }); b != nil {
				r.Rights = slices.Clone(r.Rights)
				for _, id := range b.Lacks {
					r.Rights = append(r.Rights, client.Right{ID: id})
				}
				edit(&r)
			}
		}))
		ui.Button("Delete").Disabled(fixed).OnClick(with(func(r client.Role) {
			q.ask("Delete the role “"+r.Name+"”?", "It cannot be brought back.", func() {
				a.change("“"+r.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteRole(ctx, r.ID) }, l.again)
			})
		}))
		ui.Text(func() string {
			if r := current.Get(); r != nil && r.System {
				return "A built-in role cannot be changed. Copy it instead."
			}
			return ""
		}).Style(muted, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	lacking := func() string {
		if r := current.Get(); behind(r) != nil {
			b := behind(r)
			text := "“" + r.Name + "” is like the built-in role “" + b.Like.Name + "”, and lacks rights that came with an update: " + strings.Join(b.Lacks, ", ") + ". Nobody gets a new right by itself."
			if slices.ContainsFunc(r.Rights, func(v client.Right) bool { return v.ID == "admin.rbac" }) {
				text += " Who has only this role cannot give a built-in role with these rights, because nobody gives a right they do not hold."
			}
			return text + " Look whether its people should have them. Only a super admin can add them."
		}
		var names []string
		for _, r := range l.list.Get() {
			if behind(&r) != nil {
				names = append(names, "“"+r.Name+"”")
			}
		}
		if len(names) == 0 {
			return ""
		}
		return "An update brought new rights, and roles that people made do not get them by themselves. Choose one to see what it lacks: " + strings.Join(names, ", ")
	}
	ui.Show(func() bool { return lacking() != "" }, func() { ui.Text(lacking).Style(warning, s.Padding(4, 12)).Selectable() })
	l.shows("No roles.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Role", MinWidth: 160}, {Title: "For", Width: 100}, {Title: "Rights", Width: 70, Align: s.End}, {Title: "Users", Width: 70, Align: s.End}, {Title: "Description", MinWidth: 300}}, func(r client.Role, col int) {
		kind := audiences[r.Audience]
		switch {
		case r.System:
			kind = "built-in"
		case !ours && r.Audience != "":
			kind = "the provider's"
		}
		ui.Text([...]string{r.Name, kind, itoa(len(r.Rights)), itoa(r.Users), r.Description}[col]).Style(single)
	}).Select(chosen).RowLabel(func(r client.Role) string { return r.Name }).Label("Roles").Style(s.Grow(1))
}

// defining is the page that makes or changes a role. One without an id is new.
func (a *App) defining(r client.Role, back func()) {
	ours := ui.Untrack(a.ours)
	name, description, search := ui.NewSignal(r.Name), ui.NewSignal(r.Description), ui.NewSignal("")
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Right, error) { return c.Rights(ctx) })
	had := map[string]bool{}
	for _, v := range r.Rights {
		had[v.ID] = true
	}
	has, places := ui.NewSignalFunc(had, maps.Equal[map[string]bool]), ui.NewSignalFunc(r.Holds, slices.Equal[[]client.Hold])
	whose := []string{cmp.Or(map[string]string{client.ForProvider: client.ForProvider}[r.Audience], ""), client.ForDesk, client.ForTenants}
	audience, reach := ui.NewSignal(max(0, slices.Index(whose, r.Audience))), ui.NewSignal(0)
	if r.Audience != "" && r.Audience != client.ForProvider { // it cannot go back to an ordinary role
		whose[0] = client.ForProvider
	}
	if !r.Everyone && len(r.Tenants) > 0 {
		reach.Set(1)
	}
	tenants := ui.NewSignalFunc(r.Tenants, slices.Equal[[]string])
	q := questions()
	var save func(sure bool)
	save = func(sure bool) {
		next := client.Role{ID: r.ID, Name: strings.TrimSpace(name.Peek()), Description: strings.TrimSpace(description.Peek()), Holds: places.Peek()}
		if next.Name == "" {
			a.notify("Give the role a name.")
			return
		}
		if len(l.list.Peek()) == 0 {
			a.notify("The list of rights is not there yet.")
			return
		}
		for _, id := range slices.Sorted(maps.Keys(has.Peek())) {
			next.Rights = append(next.Rights, client.Right{ID: id})
		}
		if ours {
			next.Audience = whose[audience.Peek()]
			if audience.Peek() > 0 {
				if next.Everyone = reach.Peek() == 0; !next.Everyone {
					if next.Tenants = tenants.Peek(); len(next.Tenants) == 0 {
						a.notify("Choose at least one customer, or all of them.")
						return
					}
				}
			}
		}
		c := a.client
		var lost []client.Lost
		a.work(func(ctx context.Context) (err error) { lost, err = c.DefineRole(ctx, next, sure); return err }, func(err error) {
			switch {
			case client.SignedOut(err):
				a.leave(sessionOver)
			case err != nil:
				a.notify(err.Error())
			case len(lost) > 0:
				var who []string
				for _, v := range lost {
					who = append(who, fmt.Sprintf("%s (%d)", v.Tenant, v.Count))
				}
				q.ask("Take the role away from people who have it?", "These customers no longer get it, so their people lose it at once: "+strings.Join(who, ", ")+".", func() { save(true) })
			default:
				a.notify("“" + next.Name + "” is saved")
				back()
			}
		})
	}
	what := "Change “" + r.Name + "”"
	if r.ID == "" {
		what = "New role"
	}
	sheet(what, back, func() { save(false) }, func() {
		if r.Users > 0 {
			ui.Text(fmt.Sprintf("What you change holds at once for the %d who have it.", r.Users)).Style(muted)
		}
		beside(
			func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) },
			func() { ui.Field("Description", func() { ui.TextInput(description) }) },
		)
		if ours {
			heading("Who it is for")
			ui.Segmented(audience, "Your own people", "Your help desk", "Customers")
			ui.Text(func() string {
				return [...]string{"They use it for what is yours.", "Your people get it in the tenants of customers. You choose them under “Help desk”.", "Customers give it to their own people. It may hold no more than their administrators may."}[audience.Get()]
			}).Style(muted)
			ui.DynamicOn(func() [2]bool { return [2]bool{audience.Get() > 0, reach.Get() == 1} }, func(on [2]bool) {
				if !on[0] {
					return
				}
				ui.Segmented(reach, "Every customer", "Chosen customers")
				if on[1] {
					a.customers(tenants, func(client.Tenant) bool { return true })
				}
			})
		}
		heading("Where it holds")
		ui.Text("This counts when who gives the role does not say something else.").Style(muted)
		entries(places, "Everywhere", a.where)
		next := ui.NewSignal(client.Hold{Kind: client.OneCluster})
		a.place("Only", next)
		ui.Row().Children(func() {
			ui.Button("Add this place").Disabled(func() bool { return !placed(next.Get()) || slices.Contains(places.Get(), next.Get()) }).OnClick(func() {
				places.Set(append(slices.Clone(places.Peek()), next.Peek()))
			})
		})
		heading("What it allows")
		ui.Row().Style(s.Gap(8), s.Align(s.Center), wide).Children(func() {
			ui.Text(func() string { return fmt.Sprintf("Rights chosen: %d", len(has.Get())) }).Style(push)
			ui.SearchField(search).Label("Search rights").Style(s.Width(240))
		})
		l.shows("No rights.")
		shown := func() []client.Right {
			words := strings.Fields(strings.ToLower(search.Get()))
			return slices.DeleteFunc(slices.Clone(l.list.Get()), func(v client.Right) bool {
				text := strings.ToLower(v.ID + " " + v.Description)
				return slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(text, w) })
			})
		}
		ui.List(shown, func(v client.Right) string { return v.ID }, func(v client.Right, _ ui.ListRow) {
			on := ui.NewSignal(has.Peek()[v.ID])
			ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Padding(4, 8)).Children(func() {
				ui.Checkbox(on, "").Label(v.ID).OnChange(func() {
					next := maps.Clone(has.Peek())
					if delete(next, v.ID); on.Peek() {
						next[v.ID] = true
					}
					has.Set(next)
				})
				ui.Text(v.Description).Style(single, push, s.Basis(0))
				if v.Dangerous {
					ui.Text("dangerous").Style(warning, s.Shrink(0))
				}
				ui.Text(v.ID).Style(muted, single, s.Shrink(0))
			})
		}).Label("Rights").Style(s.Height(420), wide)
	})
}

// helpers are the people of the provider who have a role in the tenants of
// customers.
func (a *App) helpers() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Helper, error) { return c.Helpers(ctx) })
	id := func(h client.Helper) string { return h.ID }
	chosen, editing, q := ui.NewSignal(""), ui.NewSignal[*client.Helper](nil), questions()
	current := ui.NewMemoFunc(func() *client.Helper { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	who := func(h client.Helper) string { return cmp.Or(h.User.Name, h.User.Email) }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Add someone").OnClick(func() { editing.Set(&client.Helper{Everyone: true}) })
		ui.Button("Change").Disabled(none).OnClick(func() { editing.Set(current.Peek()) })
		ui.Button("Take away").Disabled(none).OnClick(func() {
			h := *current.Peek()
			q.ask("Take “"+h.Role.Name+"” away from “"+who(h)+"”?", "They lose it at once in all tenants.", func() {
				a.change(who(h)+" no longer has “"+h.Role.Name+"”", func(ctx context.Context, c *client.Client) error { return c.RemoveHelper(ctx, h.ID) }, l.again)
			})
		})
		ui.Text("Your people with one role in the tenants of many customers.").Style(muted, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("Nobody.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Who", MinWidth: 160}, {Title: "Role", MinWidth: 140}, {Title: "In the tenants", MinWidth: 280}, {Title: "Until", Width: 150}}, func(h client.Helper, col int) {
		var in []string
		for _, t := range h.Reached {
			in = append(in, t.Name)
		}
		where, until := cmp.Or(strings.Join(in, ", "), "none now"), "–"
		if h.Everyone {
			where = "all: " + where
		}
		if h.Until != nil {
			until = clock(*h.Until)
		}
		ui.Text([...]string{who(h), h.Role.Name, where, until}[col]).Style(single)
	}).Select(chosen).RowLabel(who).Label("Help desk").Style(s.Grow(1))
	ui.DialogFor(editing, func(h *client.Helper, panel ui.Element) { a.helper(*h, panel, func() { editing.Set(nil) }, l.again) })
}

func (a *App) helper(h client.Helper, panel ui.Element, shut, done func()) {
	panel.Label("Help desk").Style(s.Width(480))
	user, role, reach, tenants := ui.NewSignal(h.User.ID), ui.NewSignal(h.Role.ID), ui.NewSignal(1), ui.NewSignalFunc(h.Tenants, slices.Equal[[]string])
	if h.Everyone {
		reach.Set(0)
	}
	limited, until := ui.NewSignal(h.Until != nil), ui.NewSignal(time.Now().AddDate(0, 1, 0))
	if h.Until != nil {
		until.Set(h.Until.Local())
	}
	people := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Account, error) { return c.Accounts(ctx) })
	roles := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Role, error) {
		all, err := c.Roles(ctx)
		return slices.DeleteFunc(all, func(r client.Role) bool { return r.Audience != client.ForDesk }), err
	})
	what, me := "Change what “"+cmp.Or(h.User.Name, h.User.Email)+"” has", a.user.Peek().ID
	if h.ID == "" {
		what = "Give a role of the help desk"
	}
	ui.Text(what).Style(title)
	if h.ID == "" {
		people.shows("No users.")
		roles.shows("There is no role for the help desk yet. Make one under “Roles” first.")
		beside(choice("Who", user, func() (out []client.Named) {
			for _, v := range people.list.Get() {
				if v.ID != me && v.Enabled { // nobody gives themselves a role
					out = append(out, client.Named{ID: v.ID, Name: called(v)})
				}
			}
			return out
		}), choice("Role", role, func() (out []client.Named) {
			for _, r := range roles.list.Get() {
				out = append(out, client.Named{ID: r.ID, Name: r.Name})
			}
			return out
		}))
	}
	ui.Segmented(reach, "Every customer the role is for", "Chosen customers")
	ui.DynamicOn(func() string { // the customers of the chosen role
		if r := pick(roles.list.Get(), func(r client.Role) string { return r.ID }, role.Get()); r != nil && reach.Get() == 1 {
			return r.ID
		}
		return ""
	}, func(id string) {
		if r := pick(roles.list.Peek(), func(r client.Role) string { return r.ID }, id); r != nil {
			a.customers(tenants, func(t client.Tenant) bool { return r.Everyone || slices.Contains(r.Tenants, t.ID) })
		}
	})
	ui.Checkbox(limited, "Only until a day")
	ui.Show(limited.Get, func() { ui.Field("Until", func() { ui.DateInput(until) }) })
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(shut)
		ui.PrimaryButton("Save").Disabled(func() bool {
			return user.Get() == "" || role.Get() == "" || reach.Get() == 1 && len(tenants.Get()) == 0
		}).OnClick(func() {
			next := client.Helper{ID: h.ID, Everyone: reach.Peek() == 0, Tenants: tenants.Peek(), Until: day(limited, until)}
			next.User.ID, next.Role.ID = user.Peek(), role.Peek()
			a.change("The help desk is saved", func(ctx context.Context, c *client.Client) error { return c.SaveHelper(ctx, next) }, func() { shut(); done() })
		})
	})
}
