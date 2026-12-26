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

// invites lists the invitations and sends new ones. docs/invites.md has the design.
func (a *App) invites(back func()) {
	more := ui.NewSignal(false)
	c := ui.Current()
	l := load(a, 0, func(ctx context.Context, on *client.Client) ([]client.Invite, error) {
		all, truncated, err := on.Invites(ctx)
		c.Post(func() { more.Set(truncated) })
		return all, err
	})
	id := func(v client.Invite) string { return v.ID }
	chosen, inviting, q := ui.NewSignal(""), ui.NewSignal(false), questions()
	current := ui.NewMemoFunc(func() *client.Invite { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text("Invitations").Style(title, push)
		ui.Button("Invite someone").OnClick(func() { inviting.Set(true) })
		ui.Button("Send again").Disabled(func() bool { v := current.Get(); return v == nil || !v.Again() }).OnClick(func() {
			v := *current.Peek()
			q.ask("Send the invitation for "+v.Email+" again?", "It gets a new link, and the old one stops working. The invitation is yours from then on, and counts only as long as you may give this role.", func() {
				a.sendInvite(v.Email, func(ctx context.Context, c *client.Client) (client.Invited, error) { return c.InviteAgain(ctx, v.ID) }, l.again)
			})
		})
		ui.Button("Revoke").Disabled(func() bool { v := current.Get(); return v == nil || v.State != client.InviteOpen }).OnClick(func() {
			v := *current.Peek()
			q.ask("Revoke the invitation for "+v.Email+"?", "Its link stops working at once.", func() {
				a.change("The invitation for "+v.Email+" is revoked", func(ctx context.Context, c *client.Client) error { return c.RevokeInvite(ctx, v.ID) }, l.again)
			})
		})
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("Nobody was invited yet.")
	ours := ui.Untrack(a.ours)
	columns := []ui.TableColumn{{Title: "Who", MinWidth: 170}, {Title: "State", Width: 210}, {Title: "What went wrong", MinWidth: 150}, {Title: "Role", Width: 120}, {Title: "It holds", Width: 190}, {Title: "Invited by", MinWidth: 150}, {Title: "Letter", Width: 190}}
	if ours {
		columns = slices.Insert(columns, 1, ui.TableColumn{Title: "Into", Width: 110})
	}
	ui.Table(l.list, id, columns, func(v client.Invite, col int) {
		if ours && col == 1 {
			ui.Text(v.Tenant.Name).Style(single)
			return
		}
		if ours && col > 1 {
			col--
		}
		switch col {
		case 4: // the name of a cluster can come later
			ui.Text(func() string {
				if v.VDC != nil {
					return "In the datacenter " + v.VDC.Name
				}
				return a.where(client.Hold{Kind: v.Scope.Type, Target: v.Scope.Target})
			}).Style(single)
		case 2:
			ui.Text(v.Problem).Style(single, warning)
		default:
			letter := "went out " + dated(v.Sent)
			if v.ByHand {
				letter = "passed on by hand"
			} else if v.Sent == nil {
				letter = "none"
			}
			ui.Text([...]string{v.Email, inviteState(v), "", v.Role.Name, "", v.Inviter, letter}[col]).Style(single)
		}
	}).Select(chosen).RowLabel(func(v client.Invite) string { return v.Email }).Label("Invitations").Style(s.Grow(1))
	ui.Show(more.Get, func() { ui.Text("There are more. Only the newest show.").Style(muted, s.Padding(6, 12)) })
	a.inviting(inviting, l.again)
}

func inviteState(v client.Invite) string {
	switch v.State {
	case client.InviteOpen:
		return "open until " + clock(v.Expires)
	case client.InviteExpired:
		return "ran out " + clock(v.Expires)
	}
	return cmp.Or(map[string]string{client.InviteAccepted: "accepted", client.InviteRevoked: "revoked"}[v.State], v.State) + " " + dated(v.Ended)
}

// passOn is the dialog with a link that nobody mailed. It belongs to no page, because
// the answer can take long, and nobody can read the link again.
func (a *App) passOn() {
	ui.DialogFor(a.link, func(v *client.Invited, panel ui.Element) {
		panel.Label("Pass the link on").Style(s.Width(560))
		ui.Text("Pass the link on to " + v.Email).Style(title)
		if v.Mail == client.MailFailed {
			ui.Text("The mail server did not take the letter, so nobody has the link but you. The log of the server says why.")
		} else {
			ui.Text("The server sends no letters, because it has no mail server or no address with https. So nobody has the link but you.")
		}
		ui.Text("It is shown only now. Whoever has it can join as this person, so send it to nobody else.").Style(warning)
		ui.Text(v.Link).Style(mono, s.BreakAll(true)).Selectable().Label("The link")
		if v.Warning != "" {
			ui.Text(v.Warning + ".").Style(warning)
		}
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Copy the link").OnClick(a.copies(v.Link, "The link is copied"))
			ui.PrimaryButton("I have kept it").OnClick(func() { a.link.Set(nil) })
		})
	})
}

func (a *App) linkGone(to string) {
	a.warn("The invitation for " + to + " is made, but its link cannot show any more. “Send again” makes a new one.")
}

// sendInvite sends an invitation, and shows its link when nobody mailed it.
func (a *App) sendInvite(to string, f func(context.Context, *client.Client) (client.Invited, error), after func()) {
	c, q := a.client, a.asking()
	var got client.Invited
	a.work(func(ctx context.Context) (err error) { got, err = f(ctx, c); return err }, func(err error) {
		if !a.here(q) {
			switch {
			case got.Link != "" && (a.theirs(q) || a.stage.Peek() == SignIn):
				a.linkGone(to)
			case err != nil && a.theirs(q):
				a.notify(err.Error())
			}
			return
		}
		switch {
		case client.SignedOut(err):
			a.leave(sessionOver)
			return
		case err != nil:
			a.notify(err.Error())
			return
		case got.Link != "":
			a.link.Set(&got)
		default:
			a.notify("A letter to " + to + " is on its way")
			if got.Warning != "" {
				a.warn(got.Warning + ".")
			}
		}
		after()
	})
}

// inviting is the dialog for a new invitation.
func (a *App) inviting(open *ui.Signal[bool], after func()) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Invite someone").Style(s.Width(480))
		email, role, days := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("7")
		tenant, vdc, where := ui.NewSignal(client.Provider), ui.NewSignal(""), ui.NewSignal(client.Hold{Kind: client.AsRole})
		ours := ui.Untrack(a.ours)
		ui.Text("Invite someone").Style(title)
		ui.Text("They get a link, and set a password of their own or use the account they have.").Style(muted)
		ui.Field("Email", func() { ui.TextInput(email).Focus() })
		var tenants *loaded[client.Tenant]
		if ours {
			tenants = load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Tenant, error) {
				all, err := c.Tenants(ctx)
				if client.Forbidden(err) { // who has no right to see them invites only here
					return nil, nil
				}
				return all, err
			})
			choice("Into", tenant, func() []client.Named {
				out := []client.Named{{ID: client.Provider, Name: "Your own tenant"}}
				for _, t := range tenants.list.Get() {
					if t.ID != client.Provider && t.Enabled {
						out = append(out, client.Named{ID: t.ID, Name: t.Name})
					}
				}
				return out
			})()
		}
		ui.Watch(tenant.Get, func(_, _ string) {
			role.Set("")
			vdc.Set("")
			where.Set(client.Hold{Kind: client.AsRole})
		})
		ui.DynamicOn(tenant.Get, func(in string) {
			type found struct{ roles, vdcs []client.Named }
			customer := ours && in != client.Provider
			l := load(a, 0, func(ctx context.Context, c *client.Client) ([]found, error) {
				if customer { // only these roles can be held there
					v, err := c.SSO(ctx, client.Tenant{ID: in})
					return []found{{v.Roles, v.VDCs}}, err
				}
				var f found
				all, err := c.Roles(ctx)
				for _, r := range all {
					if r.ByLink() {
						f.roles = append(f.roles, client.Named{ID: r.ID, Name: r.Name})
					}
				}
				return []found{f}, err
			})
			f := func() found {
				if all := l.list.Get(); len(all) > 0 {
					return all[0]
				}
				return found{}
			}
			choice("Role", role, func() []client.Named { return f().roles })()
			ui.Show(func() bool { return l.problem.Get() != "" }, func() { ui.Text(l.problem).Style(warning) })
			if !customer {
				a.place("It holds", where, client.Named{ID: client.AsRole, Name: "Where the role says"}, client.Named{ID: client.Everywhere, Name: "Everywhere"})
				return
			}
			choice("It holds", vdc, func() []client.Named {
				out := []client.Named{{Name: "Everywhere in the tenant"}}
				for _, v := range f().vdcs {
					out = append(out, client.Named{ID: v.ID, Name: "In the datacenter " + v.Name})
				}
				return out
			})()
		})
		ui.Field("The link works for", func() { ui.TextInput(days) }).Description("Days, from 1 to 30. It works once.")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(false) })
			ui.PrimaryButton("Invite").Disabled(func() bool {
				return strings.TrimSpace(email.Get()) == "" || role.Get() == "" || !placed(where.Get())
			}).OnClick(func() {
				n, ok := whole(days.Peek())
				if !ok || n == nil || *n < 1 || *n > 30 {
					a.notify("A link works for 1 to 30 days.")
					return
				}
				i := client.Inviting{Email: strings.TrimSpace(email.Peek()), Role: role.Peek(), Days: *n}
				if ours && tenant.Peek() != client.Provider {
					i.Tenant, i.VDC = tenant.Peek(), vdc.Peek()
				} else {
					i.Hold = where.Peek()
				}
				open.Set(false)
				a.sendInvite(i.Email, func(ctx context.Context, c *client.Client) (client.Invited, error) { return c.Invite(ctx, i) }, after)
			})
		})
	})
}
