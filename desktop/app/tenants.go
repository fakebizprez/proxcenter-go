package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// wide is a control as wide as the form it is in.
var wide = s.Of(s.Width(s.Fill))

// guarded is a page only for users with one of some rights. It asks the server
// for the rights, and says plainly who may open the page.
func (a *App) guarded(name string, rights []string, view func(client.Held)) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Held, error) {
		h, err := c.Held(ctx)
		return []client.Held{h}, err
	})
	settled(l, func(h client.Held) {
		if !h.Has(rights...) {
			ui.Row().Style(bar).Children(func() { ui.Text(name).Style(title) })
			ui.Text("You do not have the right to see this page. Ask an administrator for “"+rights[0]+"”.").Style(muted, s.Padding(8, 12))
			return
		}
		view(h)
	})
}

// settled shows one thing that was read, and makes the view again each time it
// is read again. A form in it keeps what the user types until then.
func settled[T any](l *loaded[T], view func(T)) {
	ui.Show(func() bool { return len(l.list.Get()) == 0 || l.problem.Get() != "" }, func() { l.shows("") })
	version := ui.NewSignal(0)
	ui.WatchFunc(l.list.Get, func(_, _ []T) { version.Set(version.Peek() + 1) }, nil)
	ui.DynamicOn(version.Get, func(int) {
		if all := l.list.Peek(); len(all) > 0 {
			view(all[0])
		}
	})
}

// provided are the pages of the provider, which has customers on its clusters.
// They share an entry of the sidebar, because it has no room for each.
var provided = []page{
	{title: "Tenants", view: (*App).tenants},
	{title: "Virtual datacenters", view: (*App).vdcs},
	{title: "Shared networks", view: (*App).sharedNetworks},
	{title: "Storage policies", view: (*App).policies},
	{title: "Graphics cards", view: (*App).graphics},
	{title: "Costs", view: (*App).costs},
}

func (a *App) provider() {
	if t := a.user.Peek().Tenant; t != "" && t != client.Provider {
		ui.Row().Style(bar).Children(func() { ui.Text("Provider").Style(title) })
		ui.Text("Only the provider of this server sees these pages. You work in the tenant of a customer.").Style(muted, s.Padding(8, 12))
		return
	}
	var titles []string
	for _, p := range provided {
		titles = append(titles, p.title)
	}
	at := ui.NewSignal(0)
	ui.Segmented(at, titles...).Style(s.Margin(8, 12))
	ui.DynamicOn(at.Get, func(i int) { provided[i].view(a) })
}

// loss is something to delete for good, whose name must be typed first.
type loss struct {
	name, what, lost, label string
	do                      func()
}

// losses is the dialog that asks for the name.
func losses() *ui.Signal[*loss] {
	open := ui.NewSignal[*loss](nil)
	ui.DialogFor(open, func(v *loss, panel ui.Element) {
		panel.Label(v.what).Style(s.Width(420))
		typed := ui.NewSignal("")
		ui.Text(v.what).Style(title)
		ui.Text(v.lost + " This cannot be undone.")
		ui.Field("Type its name to go on", func() { ui.TextInput(typed).Focus() }).Description(v.name)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(nil) })
			ui.Button(v.label).Disabled(func() bool { return typed.Get() != v.name }).OnClick(func() {
				open.Set(nil)
				v.do()
			})
		})
	})
	return open
}

// entry is a field for one line of text.
func entry(label string, text *ui.Signal[string]) func() {
	return func() { ui.Field(label, func() { ui.TextInput(text) }) }
}

// choice is a field that chooses one of some named things.
func choice(label string, chosen *ui.Signal[string], all func() []client.Named) func() {
	name := func(id string) string {
		if v := pick(all(), func(n client.Named) string { return n.ID }, id); v != nil {
			return v.Name
		}
		return id
	}
	return func() {
		ui.Field(label, func() {
			ui.SelectNamed(chosen, func() (ids []string) {
				for _, n := range all() {
					ids = append(ids, n.ID)
				}
				if v := chosen.Get(); v != "" && !slices.Contains(ids, v) { // it may be gone, or hidden from this user
					ids = append([]string{v}, ids...)
				}
				return ids
			}, name).Style(wide).Disabled(func() bool { return len(all()) == 0 }) // opened too early, it would stay empty
		})
	}
}

// whole reads an optional whole number. ok is false for anything else.
func whole(text string) (n *int, ok bool) {
	if text = strings.TrimSpace(text); text == "" {
		return nil, true
	}
	v, err := strconv.Atoi(text)
	return &v, err == nil
}

// shownNumber writes an optional number for a field.
func shownNumber(n *int) string {
	if n == nil {
		return ""
	}
	return itoa(*n)
}

var yesNo = map[bool]string{true: "yes", false: "no"}

var tenantKinds = map[string]string{"": "provider", client.Datacenters: "virtual datacenters", client.OwnClusters: "own clusters"}

func (a *App) tenants() {
	a.guarded("Tenants", []string{"admin.tenants", "admin.tenants.view"}, func(client.Held) {
		opened := ui.NewSignal("") // the tenant whose details show
		var which client.Tenant
		ui.DynamicOn(opened.Get, func(id string) {
			if id != "" {
				a.tenant(which, func() { opened.Set("") })
				return
			}
			a.tenantList(func(t client.Tenant) {
				which = t
				opened.Set(t.ID)
			})
		})
	})
}

func (a *App) tenantList(open func(client.Tenant)) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Tenant, error) { return c.Tenants(ctx) })
	id := func(t client.Tenant) string { return t.ID }
	chosen, editing, q, gone := ui.NewSignal(""), ui.NewSignal[*client.Tenant](nil), questions(), losses()
	current := ui.NewMemoFunc(func() *client.Tenant { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	customer := func() bool { t := current.Get(); return t != nil && t.Kind != "" }
	with := func(f func(client.Tenant)) func() {
		return func() {
			if t := current.Peek(); t != nil {
				f(*t)
			}
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text("Tenants").Style(title)
		ui.Box().Style(push)
		ui.Button("New tenant").OnClick(func() { editing.Set(&client.Tenant{Kind: client.Datacenters, Catalog: true}) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Details").Disabled(func() bool { return current.Get() == nil }).OnClick(with(open))
		ui.Button("Change").Disabled(func() bool { return current.Get() == nil }).OnClick(with(func(t client.Tenant) { editing.Set(&t) }))
		ui.Button(func() string {
			if t := current.Get(); t != nil && !t.Enabled {
				return "Let in again"
			}
			return "Pause"
		}).Disabled(func() bool { return !customer() }).OnClick(with(func(t client.Tenant) {
			if !t.Enabled {
				a.change("“"+t.Name+"” is open again", func(ctx context.Context, c *client.Client) error { return c.EnableTenant(ctx, t, true) }, l.again)
				return
			}
			q.ask("Pause “"+t.Name+"”?", "Its members are signed out and cannot sign in until you let them in again. Their kubectl access ends too. Its guests go on running.", func() {
				a.change("“"+t.Name+"” is paused", func(ctx context.Context, c *client.Client) error { return c.EnableTenant(ctx, t, false) }, l.again)
			})
		}))
		ui.Button("Delete").Disabled(func() bool { return !customer() }).OnClick(with(func(t client.Tenant) {
			gone.Set(&loss{name: t.Name, what: "Delete “" + t.Name + "”?", label: "Delete it",
				lost: "The tenant goes with its settings, its sign-in and the roles its members have there. The server refuses while it has virtual datacenters.",
				do: func() {
					a.change("“"+t.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteTenant(ctx, t) }, l.again)
				}})
		}))
	})
	l.shows("No tenants.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Tenant", MinWidth: 160}, {Title: "Has", Width: 140}, {Title: "Open", Width: 60}, {Title: "Ids of guests", Width: 130}, {Title: "API tokens", Width: 90}, {Title: "Since", Width: 135}, {Title: "Description", MinWidth: 140}}, func(t client.Tenant, col int) {
		numbers := "any"
		if t.First != nil && t.Last != nil {
			numbers = fmt.Sprintf("%d to %d", *t.First, *t.Last)
		}
		text := ui.Text([...]string{t.Name, cmp.Or(tenantKinds[t.Kind], t.Kind), yesNo[t.Enabled], numbers, yesNo[t.Tokens || t.Kind == ""], clock(t.Created), t.Description}[col]).Style(single)
		if col == 2 && !t.Enabled {
			text.Style(s.FontWeight(s.Bold))
		}
	}).Select(chosen).OnActivate(open).RowLabel(func(t client.Tenant) string { return t.Name }).Label("Tenants").Style(s.Grow(1))
	a.tenanting(editing, l.again)
}

// tenanting is the dialog that makes or changes a tenant. One without an id is
// new.
func (a *App) tenanting(opened *ui.Signal[*client.Tenant], done func()) {
	ui.DialogFor(opened, func(t *client.Tenant, panel ui.Element) {
		panel.Label("Tenant").Style(s.Width(480))
		isNew, heading := t.ID == "", "Change “"+t.Name+"”"
		if isNew {
			heading = "New tenant"
		}
		models := []string{client.Datacenters, client.OwnClusters}
		name, slug, description, kind := ui.NewSignal(t.Name), ui.NewSignal(t.Slug), ui.NewSignal(t.Description), ui.NewSignal(max(slices.Index(models, t.Kind), 0))
		from, to, tokens, catalog := ui.NewSignal(shownNumber(t.First)), ui.NewSignal(shownNumber(t.Last)), ui.NewSignal(t.Tokens), ui.NewSignal(t.Catalog)
		wanted := func() (out client.Tenant, problem string) {
			out = *t
			out.Name, out.Slug, out.Description = strings.TrimSpace(name.Get()), strings.TrimSpace(slug.Get()), strings.TrimSpace(description.Get())
			out.Tokens, out.Catalog = tokens.Get(), catalog.Get()
			if isNew {
				out.Kind = models[kind.Get()]
			}
			low, ok1 := whole(from.Get())
			high, ok2 := whole(to.Get())
			out.First, out.Last = low, high
			switch {
			case out.Name == "":
				problem = "Give the tenant a name."
			case out.Slug == "" || strings.Trim(out.Slug, "abcdefghijklmnopqrstuvwxyz0123456789-") != "":
				problem = "The short name can have small letters, digits and dashes."
			case !ok1 || !ok2 || (low == nil) != (high == nil):
				problem = "Fill in both ids as whole numbers, or none."
			}
			return out, problem
		}
		ui.Text(heading).Style(title)
		beside(func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) }, func() {
			ui.Field("Short name", func() { ui.TextInput(slug) }).Description("Part of its sign-in address.")
		})
		if isNew {
			ui.Segmented(kind, "Virtual datacenters", "Own clusters")
			ui.Text(func() string {
				if kind.Get() == 0 {
					return "It gets parts of your clusters. This cannot be changed later."
				}
				return "It has clusters of its own, which you look after. This cannot be changed later."
			}).Style(muted)
		}
		entry("Description", description)()
		if t.Kind != "" {
			beside(func() { ui.Field("Ids of its guests from", func() { ui.TextInput(from).Placeholder("any") }) }, func() { ui.Field("to", func() { ui.TextInput(to).Placeholder("any") }) })
			ui.Checkbox(tokens, "Its administrators may make API tokens")
			ui.Checkbox(catalog, "It sees the images that come with ProxCenter")
		}
		ui.Text(func() string { _, problem := wanted(); return problem }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { _, problem := wanted(); return problem != "" }).OnClick(func() {
				out := ui.Untrack(func() client.Tenant { out, _ := wanted(); return out })
				opened.Set(nil)
				a.change("“"+out.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveTenant(ctx, out) }, done)
			})
		})
	})
}

// tenant shows one tenant.
func (a *App) tenant(t client.Tenant, back func()) {
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(t.Name).Style(title)
		ui.Text(tenantKinds[t.Kind]).Style(muted, push, single)
	})
	if t.Kind == "" { // its sign-in is in the settings of the server
		a.members(t)
		return
	}
	tab := ui.NewSignal(0)
	ui.Tabs(tab, "Members", "Single sign-on").Style(s.Padding(0, 12))
	ui.TabPanels(tab, func() { a.members(t) }, func() { a.tenantSSO(t) }).Style(s.Grow(1), s.Align(s.Stretch))
}

func (a *App) members(t client.Tenant) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Member, error) { return c.Members(ctx, t) })
	id := func(m client.Member) string { return m.ID }
	name := func(m client.Member) string { return cmp.Or(m.Name, m.Email) }
	chosen, adding, q := ui.NewSignal(""), ui.NewSignal(false), questions()
	current := ui.NewMemoFunc(func() *client.Member { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Add a member").OnClick(func() { adding.Set(true) })
		ui.Button("Take out").Disabled(func() bool { m := current.Get(); return m == nil || m.Super }).OnClick(func() {
			if m := current.Peek(); m != nil {
				member := *m
				q.ask("Take “"+name(member)+"” out of “"+t.Name+"”?", "They lose the roles they have there. The account itself stays.", func() {
					a.change("“"+name(member)+"” is no longer in “"+t.Name+"”", func(ctx context.Context, c *client.Client) error { return c.RemoveMember(ctx, t, member.ID) }, l.again)
				})
			}
		})
		ui.Text(func() string {
			if m := current.Get(); m != nil && m.Super {
				return "A super administrator is in every tenant."
			}
			return ""
		}).Style(muted, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No members.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Email", MinWidth: 200}, {Title: "Name", MinWidth: 140}, {Title: "Roles here", MinWidth: 200}, {Title: "Starts here", Width: 105}, {Title: "Can sign in", Width: 105}, {Title: "Member since", Width: 140}}, func(m client.Member, col int) {
		var roles []string
		for _, r := range m.Roles {
			roles = append(roles, r.Name)
		}
		if m.Super && len(roles) == 0 {
			roles = []string{"all rights"}
		}
		ui.Text([...]string{m.Email, m.Name, cmp.Or(strings.Join(roles, ", "), "none"), yesNo[m.Home], yesNo[m.Enabled], clock(m.Joined)}[col]).Style(single)
	}).Select(chosen).RowLabel(name).Label("Members").Style(s.Grow(1))

	ui.Dialog(adding, func(panel ui.Element) {
		panel.Label("Add a member").Style(s.Width(420))
		user, role, home := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(false)
		people := load(a, 0, func(ctx context.Context, c *client.Client) (out []client.Named, err error) {
			all, err := c.Accounts(ctx)
			for _, v := range all {
				out = append(out, client.Named{ID: v.ID, Name: strings.TrimPrefix(v.Name+", "+v.Email, ", ")})
			}
			return out, err
		})
		// Only these roles can be held in the tenant of a customer.
		roles := load(a, 0, func(ctx context.Context, c *client.Client) (out []client.Named, err error) {
			if t.Kind != "" {
				v, err := c.SSO(ctx, t)
				return v.Roles, err
			}
			all, err := c.Roles(ctx)
			for _, r := range all {
				out = append(out, client.Named{ID: r.ID, Name: r.Name})
			}
			return out, err
		})
		ui.Text("Add a member").Style(title)
		choice("User", user, func() []client.Named {
			return slices.DeleteFunc(slices.Clone(people.list.Get()), func(n client.Named) bool { return pick(l.list.Get(), id, n.ID) != nil })
		})()
		choice("Role", role, func() []client.Named { return roles.list.Get() })()
		ui.Text("Without a role they may only look. Someone who has a role here already keeps it.").Style(muted)
		ui.Checkbox(home, "They work here after they sign in")
		ui.Text(func() string { return cmp.Or(people.problem.Get(), roles.problem.Get()) }).Style(warning)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { adding.Set(false) })
			ui.PrimaryButton("Add").Disabled(func() bool { return user.Get() == "" }).OnClick(func() {
				who, what, start := user.Peek(), role.Peek(), home.Peek()
				adding.Set(false)
				a.change("They are in “"+t.Name+"” now", func(ctx context.Context, c *client.Client) error { return c.AddMember(ctx, t, who, what, start) }, l.again)
			})
		})
	})
}

func (a *App) tenantSSO(t client.Tenant) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.SSO, error) {
		v, err := c.SSO(ctx, t)
		return []client.SSO{v}, err
	})
	settled(l, func(v client.SSO) { a.ssoForm(t, v, l.again) })
}

// commas reads a list the user typed.
func commas(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(",; \n", r) })
}

func (a *App) ssoForm(t client.Tenant, v client.SSO, saved func()) {
	q := questions()
	on, name, issuer, id, secret, scopes := ui.NewSignal(v.Enabled), ui.NewSignal(v.Name), ui.NewSignal(v.Issuer), ui.NewSignal(v.ClientID), ui.NewSignal(""), ui.NewSignal(v.Scopes)
	authorization, token, info := ui.NewSignal(v.Authorization), ui.NewSignal(v.Token), ui.NewSignal(v.UserInfo)
	email, called, groups, domains := ui.NewSignal(v.ClaimEmail), ui.NewSignal(v.ClaimName), ui.NewSignal(v.ClaimGroups), ui.NewSignal(strings.Join(v.Domains, ", "))
	provision, role, passwords, redirect, need, every := ui.NewSignal(v.Provision), ui.NewSignal(v.DefaultRole), ui.NewSignal(v.Passwords), ui.NewSignal(v.Redirect), ui.NewSignal(v.NeedGroup), ui.NewSignal(v.Strategy == "cumulative")
	self, trusted, mapping, adding, more := ui.NewSignal(v.SelfService), ui.NewSignal(v.Trusted), ui.NewSignalFunc(v.Mapping, slices.Equal[[]client.GroupRole]), ui.NewSignal(false), ui.NewSignal(false)
	roles := func() []client.Named { return v.Roles }
	named := func(all []client.Named, id string) string {
		if n := pick(all, func(n client.Named) string { return n.ID }, id); n != nil {
			return n.Name
		}
		return id
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text(func() string {
			switch {
			case !v.Configured:
				return "Not set up. Members sign in with a password."
			case !v.Enabled:
				return "Set up, but turned off."
			}
			return "Members sign in with " + v.Name + "."
		}).Style(push)
		ui.Button("Test the issuer").Disabled(func() bool { return strings.TrimSpace(issuer.Get()) == "" }).OnClick(func() {
			address, c, problem := strings.TrimSpace(issuer.Peek()), a.client, ""
			a.work(func(ctx context.Context) (err error) { problem, err = c.TrySSO(ctx, address); return err }, func(err error) {
				switch {
				case err != nil:
					a.notify("The issuer did not answer: " + err.Error())
				case problem != "":
					a.notify("The issuer did not answer: " + problem)
				default:
					a.notify("The issuer answers as it should")
				}
			})
		})
		ui.Button("Forget it").Disabled(!v.Configured).OnClick(func() {
			q.ask("Forget the identity provider of “"+t.Name+"”?", "Its address, its secret and the roles of its groups are gone. Members who only sign in there cannot sign in any more.", func() {
				a.change("The identity provider is forgotten", func(ctx context.Context, c *client.Client) error { return c.DeleteSSO(ctx, t) }, saved)
			})
		})
		ui.PrimaryButton("Save").OnClick(func() {
			next, clear := v, secret.Peek()
			next.Enabled, next.Name, next.Issuer, next.ClientID, next.Scopes = on.Peek(), strings.TrimSpace(name.Peek()), strings.TrimSpace(issuer.Peek()), strings.TrimSpace(id.Peek()), strings.TrimSpace(scopes.Peek())
			next.Authorization, next.Token, next.UserInfo = strings.TrimSpace(authorization.Peek()), strings.TrimSpace(token.Peek()), strings.TrimSpace(info.Peek())
			next.ClaimEmail, next.ClaimName, next.ClaimGroups, next.Domains = strings.TrimSpace(email.Peek()), strings.TrimSpace(called.Peek()), strings.TrimSpace(groups.Peek()), commas(domains.Peek())
			next.Provision, next.DefaultRole, next.Passwords, next.Redirect, next.NeedGroup, next.SelfService, next.Trusted = provision.Peek(), role.Peek(), passwords.Peek(), redirect.Peek(), need.Peek(), self.Peek(), trusted.Peek()
			next.Mapping, next.Strategy = mapping.Peek(), "first_match"
			if every.Peek() {
				next.Strategy = "cumulative"
			}
			a.change("The sign-in of “"+t.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveSSO(ctx, t, next, clear) }, saved)
		})
	})
	ui.ScrollView().Style(s.Grow(1)).Children(func() {
		ui.Column().Style(s.Padding(12), s.Gap(12), s.MaxWidth(680)).Children(func() {
			ui.Checkbox(on, "Members can sign in at their own identity provider")
			beside(entry("Name on the button", name), entry("Issuer address", issuer))
			beside(entry("Client id", id), func() {
				hint := ""
				if v.HasSecret {
					hint = "stays as it is"
				}
				ui.Field("Client secret", func() { ui.TextInput(secret).Password(true).Placeholder(hint) })
			})
			ui.Text("The identity provider must know this address: " + v.Callback).Style(muted).Selectable()
			ui.Text("Members sign in at " + v.Login).Style(muted).Selectable()
			heading("Who may sign in")
			ui.Field("Only these e-mail domains", func() { ui.TextInput(domains).Placeholder("any") }).Description("With commas between them.")
			ui.Checkbox(provision, "Make an account at the first sign-in")
			ui.Checkbox(need, "Only members of a group below may sign in")
			ui.Checkbox(passwords, "They may use a password too")
			ui.Checkbox(redirect, "Go straight to the identity provider")
			heading("Roles")
			choice("Role without a group", role, roles)()
			ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
				ui.Checkbox(every, "Every matching group counts, not only the first").Style(push)
				ui.Button("Add a group").OnClick(func() { adding.Set(true) })
			})
			entries(mapping, "No group has a role of its own.", func(m client.GroupRole) string {
				where := "everywhere in the tenant"
				if m.VDC != "" {
					where = "in " + named(v.VDCs, m.VDC)
				}
				return m.Group + ": " + named(v.Roles, m.Role) + ", " + where
			})
			heading("Who looks after this")
			ui.Checkbox(self, "The administrators of the tenant set this up themselves")
			ui.Show(func() bool { return !self.Get() }, func() {
				ui.Checkbox(trusted, "The addresses may be inside your own network")
				ui.Text("Turn this on only for an identity provider that you know. The server then calls any address you enter.").Style(muted)
			})
			ui.Collapsible("Addresses and fields the issuer does not name", more, func() {
				ui.Column().Style(s.Gap(12), s.Padding(8, 0), wide).Children(func() {
					beside(entry("Authorization address", authorization), entry("Token address", token))
					beside(entry("User address", info), entry("Scopes", scopes))
					beside(entry("Field with the e-mail", email), entry("Field with the name", called), entry("Field with the groups", groups))
				})
			})
		})
	})
	ui.Dialog(adding, func(panel ui.Element) {
		panel.Label("Add a group").Style(s.Width(420))
		group, role, where := ui.NewSignal(""), ui.NewSignal(v.DefaultRole), ui.NewSignal("")
		ui.Text("Add a group").Style(title)
		ui.Field("Group", func() { ui.TextInput(group).Focus() }).Description("As the identity provider names it.")
		choice("Role of its members", role, roles)()
		choice("Where it holds", where, func() []client.Named {
			return append([]client.Named{{Name: "Everywhere in the tenant"}}, v.VDCs...)
		})()
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { adding.Set(false) })
			ui.PrimaryButton("Add").Disabled(func() bool { return strings.TrimSpace(group.Get()) == "" || role.Get() == "" }).OnClick(func() {
				mapping.Set(append(slices.Clone(mapping.Peek()), client.GroupRole{Group: strings.TrimSpace(group.Peek()), Tenant: t.ID, VDC: where.Peek(), Role: role.Peek()}))
				adding.Set(false)
			})
		})
	})
}
