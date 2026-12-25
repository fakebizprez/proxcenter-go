package app

import (
	"cmp"
	"context"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// signingIn is the page about other ways to sign in than with an account of
// ProxCenter.
func (a *App) signingIn() {
	tab := ui.NewSignal(0)
	ui.Row().Style(bar).Children(func() { ui.Text("Sign-in").Style(title) })
	ui.Tabs(tab, "Directory", "Single sign-on").Style(s.Padding(0, 12))
	ui.TabPanels(tab, a.directorySettings, a.ssoSettings).Style(s.Grow(1), s.Align(s.Stretch))
}

// form shows the settings a page reads, once they are there and again after
// they were saved.
func form[T any](l *loaded[T], view func(T)) {
	first := ui.NewMemoFunc(func() *T {
		if all := l.list.Get(); len(all) > 0 {
			return &all[0]
		}
		return nil
	}, nil)
	ui.Show(func() bool { return first.Get() == nil }, func() { l.shows("") })
	ui.DynamicOn(first.Get, func(v *T) {
		if v == nil {
			return
		}
		ui.ScrollView().Style(s.Grow(1)).Children(func() {
			ui.Column().Style(s.Padding(12), s.Gap(12), s.MaxWidth(720)).Children(func() { view(*v) })
		})
	})
}

// secretHint is what an empty field for a secret means.
func secretHint(has bool) string {
	if has {
		return "Empty keeps the stored one"
	}
	return ""
}

func (a *App) directorySettings() {
	type state struct {
		client.Directory
		roles []client.Role
	}
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]state, error) {
		d, err := c.Directory(ctx)
		if err != nil {
			return nil, err
		}
		roles, err := c.Roles(ctx)
		return []state{{d, roles}}, err
	})
	form(l, func(v state) {
		text := func(v string) *ui.Signal[string] { return ui.NewSignal(v) }
		on, address, account, password, base := ui.NewSignal(v.On), text(v.Address), text(v.Account), text(""), text(v.Base)
		filter, email, name, group := text(v.Filter), text(v.Email), text(v.Name), text(v.GroupAttribute)
		strict, ca, need, allowed, role := ui.NewSignal(!v.Unchecked), text(v.CA), ui.NewSignal(v.NeedGroup), text(strings.Join(v.Allowed, "\n")), text(v.Role)
		rows := newGroupRoles(v.Mapping)
		user, found := text(""), text("")
		typed := func() client.Directory {
			out := v.Directory
			out.On, out.Address, out.Account, out.Password, out.Base = on.Peek(), strings.TrimSpace(address.Peek()), strings.TrimSpace(account.Peek()), password.Peek(), strings.TrimSpace(base.Peek())
			out.Filter, out.Email, out.Name, out.GroupAttribute = filter.Peek(), email.Peek(), name.Peek(), group.Peek()
			out.Unchecked, out.CA, out.NeedGroup, out.Role, out.Mapping = !strict.Peek(), ca.Peek(), need.Peek(), role.Peek(), rows.read()
			out.Allowed = []string{}
			for line := range strings.Lines(allowed.Peek()) {
				if line = strings.TrimSpace(line); line != "" {
					out.Allowed = append(out.Allowed, line)
				}
			}
			return out
		}
		ui.Text("People sign in with their account of an LDAP directory, such as Active Directory. They get an account here at their first sign-in.")
		ui.Checkbox(on, "Let people of the directory sign in")
		ui.Field("Address", func() { ui.TextInput(address).Placeholder("ldaps://directory.example.com") }).Description("Use ldaps:// if the directory has it. With ldap:// the server asks for encryption, but goes on without it when the directory has none.")
		beside(func() {
			ui.Field("Account to look people up", func() { ui.TextInput(account).Placeholder("cn=reader,dc=example,dc=com") })
		}, func() {
			ui.Field("Password of the account", func() { ui.TextInput(password).Password(true).Placeholder(secretHint(v.HasPassword)) })
		})
		ui.Field("Where to look", func() { ui.TextInput(base).Placeholder("dc=example,dc=com") })
		ui.Field("Filter", func() { ui.TextInput(filter) }).Description("{{username}} is what the person typed. For Active Directory: (sAMAccountName={{username}})")
		beside(func() { ui.Field("Attribute with the address", func() { ui.TextInput(email) }) }, func() { ui.Field("Attribute with the name", func() { ui.TextInput(name) }) }, func() { ui.Field("Attribute with the groups", func() { ui.TextInput(group) }) })
		ui.Checkbox(strict, "Check the certificate of the directory")
		ui.Show(func() bool { return !strict.Get() }, func() {
			ui.Text("Anyone who can get between the server and the directory can then read the passwords of everybody.").Style(warning)
		})
		ui.Show(strict.Get, func() {
			ui.Field("Its authority, as PEM", func() {
				ui.TextArea(ca).Placeholder("Empty for the authorities of the system").Style(s.Height(70))
			})
		})
		ui.Text("Who gets what").Style(s.FontWeight(s.Bold))
		ui.Checkbox(need, "Only let these groups in")
		ui.Show(need.Get, func() {
			ui.Field("Groups, one in each line", func() { ui.TextArea(allowed).Style(s.Height(70)) })
		})
		rows.view(v.roles, nil, "The first group that fits decides. A role that somebody gave by hand stays.")
		ui.Field("Role of everyone else", func() { rolePicker(role, v.roles) })
		ui.Text("Try it").Style(s.FontWeight(s.Bold))
		ui.Text("This uses the settings above, saved or not. No password of the person is needed.").Style(muted)
		beside(func() {
			ui.Field("User name", func() { ui.TextInput(user).Placeholder("Empty to try the connection only") })
		}, func() {
			ui.Row().Style(s.Padding(22, 0, 0, 0)).Children(func() {
				ui.Button("Try").OnClick(func() {
					c, d, who := a.client, typed(), strings.TrimSpace(user.Peek())
					var got *client.Found
					found.Set("…")
					a.work(func(ctx context.Context) (err error) { got, err = c.TryDirectory(ctx, d, who); return err }, func(err error) {
						switch {
						case client.SignedOut(err):
							a.leave(sessionOver)
						case err != nil:
							found.Set("It does not work: " + err.Error())
						case got == nil:
							found.Set("The directory answers, and the account may look.")
						default:
							found.Set(about(*got, v.roles))
						}
					})
				})
			})
		})
		ui.Text(found).Selectable()
		ui.Row().Style(buttons).Children(func() {
			ui.PrimaryButton("Save").OnClick(func() {
				d := typed()
				a.change("The settings of the directory are saved", func(ctx context.Context, c *client.Client) error { return c.SetDirectory(ctx, d) }, l.again)
			})
		})
	})
}

// about says who was found and what they would get.
func about(f client.Found, roles []client.Role) string {
	out := "Found " + cmp.Or(f.Name, f.DN) + ", " + cmp.Or(f.Email, "without an e-mail address") + ".\n"
	switch {
	case f.Email == "":
		out += "They cannot sign in, because an account needs an address.\n"
	case !f.Allowed:
		out += "They cannot sign in, because none of their groups is let in.\n"
	default:
		out += "They would get the role " + roleName(roles, f.Role) + ".\n"
	}
	if len(f.Groups) == 0 {
		return out + "The directory names no groups for them."
	}
	return out + "Groups:\n" + strings.Join(f.Groups, "\n")
}

func roleName(roles []client.Role, id string) string {
	if i := slices.IndexFunc(roles, func(r client.Role) bool { return r.ID == id }); i >= 0 {
		return roles[i].Name
	}
	return id
}

func rolePicker(role *ui.Signal[string], roles []client.Role) {
	var ids []string
	for _, r := range roles {
		ids = append(ids, r.ID)
	}
	// Older settings leave out how an id begins.
	if at := "role_" + role.Peek(); !slices.Contains(ids, role.Peek()) && slices.Contains(ids, at) {
		role.Set(at)
	}
	if at := role.Peek(); at != "" && !slices.Contains(ids, at) {
		ids = append(ids, at)
	}
	ui.SelectNamed(role, ids, func(id string) string { return roleName(roles, id) }).Label("Role").Style(s.Width(s.Fill))
}

func (a *App) ssoSettings() {
	type state struct {
		client.ProviderSSO
		roles []client.Role
	}
	q := questions()
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]state, error) {
		v, err := c.ProviderSSO(ctx)
		if err != nil {
			return nil, err
		}
		roles, err := c.Roles(ctx)
		return []state{{v, roles}}, err
	})
	form(l, func(v state) {
		text := func(v string) *ui.Signal[string] { return ui.NewSignal(v) }
		yes := func(v bool) *ui.Signal[bool] { return ui.NewSignal(v) }
		on, name, issuer, id, secret, scopes := yes(v.On), text(v.Name), text(v.Issuer), text(v.ClientID), text(""), text(v.Scopes)
		email, group, role := text(v.EmailClaim), text(v.GroupClaim), text(v.Role)
		newcomers, local, force, checked, all, need, every := yes(v.Newcomers), yes(v.Local), yes(v.Force), yes(v.NeedChecked), yes(v.AllChecked), yes(v.NeedGroup), yes(v.Strategy == client.AllRows)
		rows := newGroupRoles(v.Mapping)
		typed := func() client.ProviderSSO {
			out := v.ProviderSSO
			out.On, out.Name, out.Issuer, out.ClientID, out.Secret, out.Scopes = on.Peek(), strings.TrimSpace(name.Peek()), strings.TrimSpace(issuer.Peek()), strings.TrimSpace(id.Peek()), secret.Peek(), scopes.Peek()
			out.EmailClaim, out.GroupClaim, out.Role = email.Peek(), group.Peek(), role.Peek()
			out.Newcomers, out.Local, out.Force, out.NeedChecked, out.AllChecked, out.NeedGroup = newcomers.Peek(), local.Peek(), force.Peek(), checked.Peek(), all.Peek(), need.Peek()
			out.Mapping, out.Strategy = rows.read(), "first_match"
			if every.Peek() {
				out.Strategy = client.AllRows
			}
			return out
		}
		ui.Text("People sign in at an identity provider with OpenID Connect, such as Microsoft Entra ID, Keycloak or Google.")
		ui.Checkbox(on, "Let people of the identity provider sign in")
		ui.Field("Address to enter at the provider", func() { ui.Text(v.Back).Selectable() })
		beside(func() { ui.Field("Name on the button", func() { ui.TextInput(name) }) }, func() {
			ui.Field("Issuer", func() { ui.TextInput(issuer).Placeholder("https://login.example.com") })
		})
		beside(func() { ui.Field("Client ID", func() { ui.TextInput(id) }) }, func() {
			ui.Field("Client secret", func() { ui.TextInput(secret).Password(true).Placeholder(secretHint(v.HasSecret)) })
		})
		beside(func() { ui.Field("Scopes", func() { ui.TextInput(scopes) }) }, func() { ui.Field("Claim with the address", func() { ui.TextInput(email) }) }, func() { ui.Field("Claim with the groups", func() { ui.TextInput(group) }) })
		ui.Text("Who may sign in").Style(s.FontWeight(s.Bold))
		ui.Checkbox(newcomers, "Make an account for someone new")
		ui.Checkbox(checked, "Only link an existing account when the provider checked the address")
		ui.Checkbox(all, "This provider checks every address, even if it does not say so")
		ui.Checkbox(need, "Only let people in who are in a group below")
		rows.view(v.roles, v.Places, "The first group that fits decides, in each tenant or datacenter. A role that somebody gave by hand stays.")
		ui.Checkbox(every, "Give the roles of all groups that fit, not only of the first")
		ui.Field("Role when the provider names no groups", func() { rolePicker(role, v.roles) })
		ui.Text("Accounts of ProxCenter").Style(s.FontWeight(s.Bold))
		ui.Checkbox(local, "Offer to sign in with an account of ProxCenter")
		ui.Checkbox(force, "Go to the provider right away in the web interface")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Ask the provider").OnClick(func() {
				at := typed()
				a.change("The provider answers. Only a real sign-in shows whether the client ID and the secret are right.", func(ctx context.Context, c *client.Client) error { return c.TryProviderSSO(ctx, at) }, nil)
			})
			ui.Box().Style(push)
			ui.PrimaryButton("Save").OnClick(func() {
				at := typed()
				save := func() {
					a.change("The settings of single sign-on are saved", func(ctx context.Context, c *client.Client) error { return c.SetProviderSSO(ctx, at) }, l.again)
				}
				if at.On && !at.Local && v.Local {
					q.ask("Hide the sign-in with a ProxCenter account?", "Nobody can sign in when the identity provider is down or these settings are wrong. Sign in through the provider once before you do this.", save)
					return
				}
				save()
			})
		})
	})
}

// groupRoles edits which group gets which role.
type groupRoles struct {
	rows *ui.Signal[[]groupRow]
	next int
}

type groupRow struct {
	id                 int
	group, role, place *ui.Signal[string]
}

func newGroupRoles(rows []client.MappedGroup) *groupRoles {
	g := &groupRoles{rows: ui.NewSignalFunc([]groupRow(nil), nil)}
	for _, r := range rows {
		g.add(r)
	}
	return g
}

const between = "/" // no id has one

func (g *groupRoles) add(r client.MappedGroup) {
	g.next++
	at := cmp.Or(r.Tenant, "default")
	if r.VDC != "" {
		at += between + r.VDC
	}
	g.rows.Set(append(slices.Clone(g.rows.Peek()), groupRow{g.next, ui.NewSignal(r.Group), ui.NewSignal(r.Role), ui.NewSignal(at)}))
}

// read returns the rows that name a group.
func (g *groupRoles) read() []client.MappedGroup {
	out := []client.MappedGroup{}
	for _, r := range g.rows.Peek() {
		tenant, vdc, _ := strings.Cut(r.place.Peek(), between)
		out = append(out, client.MappedGroup{Group: strings.TrimSpace(r.group.Peek()), Tenant: tenant, VDC: vdc, Role: r.role.Peek()})
	}
	return client.Trim(out)
}

// view shows the rows. places is nil when a role can only hold in one place.
func (g *groupRoles) view(roles []client.Role, places []client.WhereMapped, explain string) {
	ui.Text(explain).Style(muted)
	ids, names := []string{}, map[string]string{client.EveryTenant: "Every tenant the role is meant for"}
	for _, p := range places {
		id := p.Tenant
		if p.VDC != "" {
			id += between + p.VDC
		}
		ids, names[id] = append(ids, id), p.Name
	}
	ids = append(ids, client.EveryTenant)
	ui.For(g.rows, func(r groupRow) int { return r.id }, func(r groupRow) {
		at := func() int {
			return slices.IndexFunc(g.rows.Get(), func(o groupRow) bool { return o.id == r.id })
		}
		beside(func() { ui.TextInput(r.group).Placeholder("Name of the group").Label("Group") }, func() { rolePicker(r.role, roles) }, func() {
			ui.Row().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
				if places != nil {
					ui.SelectNamed(r.place, ids, func(id string) string { return cmp.Or(names[id], id) }).Label("Where").Style(s.Grow(1))
				}
				ui.Button("Up").Disabled(func() bool { return at() <= 0 }).OnClick(func() {
					if i := ui.Untrack(at); i > 0 {
						rows := slices.Clone(g.rows.Peek())
						rows[i-1], rows[i] = rows[i], rows[i-1]
						g.rows.Set(rows)
					}
				})
				ui.Button("Remove").OnClick(func() {
					g.rows.Set(slices.DeleteFunc(slices.Clone(g.rows.Peek()), func(o groupRow) bool { return o.id == r.id }))
				})
			})
		})
	})
	ui.Row().Children(func() {
		ui.Button("Add a group").OnClick(func() {
			role := "role_viewer"
			if len(roles) > 0 && !slices.ContainsFunc(roles, func(r client.Role) bool { return r.ID == role }) {
				role = roles[0].ID
			}
			g.add(client.MappedGroup{Role: role})
		})
	})
}
