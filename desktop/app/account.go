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

// whereIWork chooses the tenant to work in, for those who have several.
func (a *App) whereIWork() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Named, error) { return c.OwnTenants(ctx) })
	now := cmp.Or(a.user.Peek().Tenant, client.Provider)
	chosen := ui.NewSignal(now)
	ui.Watch(chosen.Get, func(next, _ string) {
		if next != now {
			a.workIn(next, func() { chosen.Set(now) })
		}
	})
	ui.Show(func() bool { return len(l.list.Get()) > 1 }, func() {
		ui.Column().Style(s.Padding(0, 12), wide).Children(choice("You work in", chosen, l.list.Get))
	})
}

// workIn goes to another tenant. Everything on the screen is of the old one.
func (a *App) workIn(tenant string, failed func()) {
	c := a.client
	var u *client.User
	a.work(func(ctx context.Context) (err error) {
		if err = c.WorkIn(ctx, tenant); err == nil {
			u, err = c.User(ctx)
		}
		return err
	}, func(err error) {
		if client.SignedOut(err) || err == nil && u == nil {
			a.leave(sessionOver)
			return
		}
		if err != nil {
			a.notify(err.Error())
			failed()
			return
		}
		a.Close()
		a.host.CloseWindows()
		a.inventory.Set(nil)
		a.search.Set("")
		a.opened.Set([2]string{})
		a.page.Set("overview")
		a.enter(*u)
	})
}

// me is the page about who is signed in.
func (a *App) me() {
	u := a.user.Peek()
	ui.Row().Style(bar).Children(func() { ui.Text("Your account").Style(title) })
	ui.ScrollView().Style(s.Grow(1)).Children(func() {
		ui.Column().Style(s.Padding(12), s.Gap(12), s.MaxWidth(760)).Children(func() {
			name := ui.NewSignal(u.Name)
			fact("Email", u.Email)
			ui.Row().Style(s.Gap(8), s.Align(s.End), wide).Children(func() {
				ui.Column().Style(push).Children(entry("Name", name))
				ui.Button("Save the name").Disabled(func() bool { return strings.TrimSpace(name.Get()) == a.user.Get().Name }).OnClick(func() {
					next := strings.TrimSpace(name.Peek())
					a.change("Your name is saved", func(ctx context.Context, c *client.Client) error { return c.Rename(ctx, u.ID, next) }, func() {
						u := a.user.Peek()
						u.Name = next
						a.user.Set(u)
					})
				})
			})
			factor := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.OwnFactor, error) {
				f, err := c.OwnFactor(ctx)
				return []client.OwnFactor{f}, err
			})
			settled(factor, func(f client.OwnFactor) {
				if f.Password {
					a.ownPassword()
				}
				a.ownFactor(f, factor.again)
			})
			a.ownSessions()
		})
	})
}

func (a *App) ownPassword() {
	password, again := ui.NewSignal(""), ui.NewSignal("")
	heading("Password")
	beside(func() {
		ui.Field("New password", func() { ui.TextInput(password).Password(true) }).Description("At least 8 characters.")
	}, func() { ui.Field("Once more", func() { ui.TextInput(again).Password(true) }) })
	ui.Row().Style(s.Gap(12), s.Align(s.Center)).Children(func() {
		ui.Button("Change the password").Disabled(func() bool { return len(password.Get()) < leastPassword || password.Get() != again.Get() }).OnClick(func() {
			c, id, next := a.client, a.user.Peek().ID, password.Peek()
			a.work(func(ctx context.Context) error { return c.SetPassword(ctx, id, next) }, func(err error) {
				if err != nil && !client.SignedOut(err) {
					a.notify(err.Error())
					return
				}
				a.leave("Your password has changed. Sign in with the new one.")
			})
		})
		ui.Text(func() string {
			if again.Get() != "" && password.Get() != again.Get() {
				return "The two are not the same."
			}
			return "You are signed out everywhere then, also here."
		}).Style(muted)
	})
}

func (a *App) ownFactor(f client.OwnFactor, changed func()) {
	asked, codes, setting := ui.NewSignal[*proving](nil), ui.NewSignal(""), ui.NewSignal(false)
	heading("Second factor")
	switch {
	case !f.On:
		ui.Text("Your password alone is enough to sign in. With a second factor, a code from an app on your phone is needed too.").Style(muted)
	case f.Left < 4:
		ui.Text("On. Recovery codes left: " + itoa(f.Left) + ". Make new ones before you run out.").Style(warning)
	default:
		ui.Text("On since " + at(f.Since) + ". Recovery codes left: " + itoa(f.Left) + ".").Style(muted)
	}
	ui.Row().Style(s.Gap(8)).Children(func() {
		if !f.On {
			ui.Button("Set up a second factor").OnClick(func() { setting.Set(true) })
			return
		}
		ui.Button("Use another app").OnClick(func() { setting.Set(true) })
		ui.Button("New recovery codes").OnClick(func() {
			asked.Set(&proving{what: "New recovery codes", detail: "The ones you have stop working.", button: "Make them", do: func(c *client.Client, p client.Proof) (func(), error) {
				got, err := c.NewRecoveryCodes(context.Background(), p)
				return func() { codes.Set(strings.Join(got, "\n")) }, err
			}})
		})
		ui.Button("Turn it off").OnClick(func() {
			asked.Set(&proving{what: "Turn the second factor off?", detail: "Your password alone is then enough to sign in. Personal access to Kubernetes clusters ends.", button: "Turn it off", do: func(c *client.Client, p client.Proof) (func(), error) {
				err := c.DropFactor(context.Background(), p)
				return func() { a.notify("The second factor is off"); changed() }, err
			}})
		})
	})
	ui.DialogFor(asked, func(p *proving, panel ui.Element) {
		panel.Label(p.what).Style(s.Width(400))
		ui.Text(p.what).Style(title)
		ui.Text(p.detail).Style(muted)
		a.prove(f.Password, p.button, func() { asked.Set(nil) }, func(proof client.Proof, wrong func(error)) {
			c := a.client
			var then func()
			a.work(func(context.Context) (err error) { then, err = p.do(c, proof); return err }, func(err error) {
				if err != nil {
					wrong(err)
					return
				}
				asked.Set(nil)
				then()
			})
		})
	})
	ui.Dialog(setting, func(panel ui.Element) {
		panel.Label("Second factor").Style(s.Width(420))
		ui.Text("Second factor").Style(title)
		a.enrolling(f.On, f.Password, func() { setting.Set(false) }, func() { setting.Set(false); changed() })
	})
	ui.DialogFor(codes, func(got string, panel ui.Element) {
		panel.Label("Recovery codes").Style(s.Width(420))
		ui.Text("Recovery codes").Style(title)
		a.recoveryCodes(got, func() { codes.Set(""); changed() })
	})
}

// proving is a change for which the user shows again who they are.
type proving struct {
	what, detail, button string
	do                   func(*client.Client, client.Proof) (then func(), err error)
}

// prove asks for the password, if there is one, and a code.
func (a *App) prove(password bool, button string, shut func(), do func(p client.Proof, wrong func(error))) {
	secret, code, problem, busy := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(false)
	ready := func() bool { return !busy.Get() && code.Get() != "" && (!password || secret.Get() != "") }
	try := func() {
		if !ui.Untrack(ready) {
			return
		}
		busy.Set(true)
		do(client.Proof{Password: secret.Peek(), Code: strings.TrimSpace(code.Peek())}, func(err error) {
			busy.Set(false)
			problem.Set(err.Error())
		})
	}
	if password {
		ui.Field("Your password", func() { ui.TextInput(secret).Password(true).OnSubmit(try).Focus() })
	}
	ui.Field("Code of your second factor", func() { ui.TextInput(code).OnSubmit(try) }).Description("Or a recovery code. Each works once.")
	ui.Show(func() bool { return problem.Get() != "" }, func() { ui.Text(problem).Style(warning) })
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(shut)
		ui.PrimaryButton(button).Disabled(func() bool { return !ready() }).OnClick(try)
	})
}

// enrolling sets up a second factor in three steps: who has one already proves
// who they are, then the app scans the picture, and then the recovery codes
// show. on says that there is one already, and password that the account has a
// password.
func (a *App) enrolling(on, password bool, shut, done func()) {
	made, codes, problem := ui.NewSignal[*client.NewFactor](nil), ui.NewSignal(""), ui.NewSignal("")
	start := func(p client.Proof, wrong func(error)) {
		c := a.client
		var f client.NewFactor
		a.work(func(ctx context.Context) (err error) { f, err = c.StartFactor(ctx, p); return err }, func(err error) {
			if err != nil {
				wrong(err)
				return
			}
			made.Set(&f)
		})
	}
	if !on {
		start(client.Proof{}, func(err error) { problem.Set(err.Error()) })
	}
	ui.DynamicOn(func() int {
		switch {
		case codes.Get() != "":
			return 2
		case made.Get() != nil:
			return 1
		}
		return 0
	}, func(step int) {
		switch {
		case step == 2:
			a.recoveryCodes(codes.Peek(), done)
			return
		case step == 0 && on:
			ui.Text("First show who you are, with the app you use now.").Style(muted)
			a.prove(password, "Go on", shut, start)
			return
		case step == 0:
			ui.Text(func() string { return cmp.Or(problem.Get(), "Reading…") }).Style(muted)
			ui.Row().Style(buttons).Children(func() { ui.Button("Cancel").OnClick(shut) })
			return
		}
		f := *made.Peek()
		code, old, secret, busy := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(false)
		finish := func() {
			if busy.Peek() || len(code.Peek()) < 6 {
				return
			}
			c, typed, proof := a.client, code.Peek(), client.Proof{Password: secret.Peek(), Code: strings.TrimSpace(old.Peek())}
			var got []string
			busy.Set(true)
			a.work(func(ctx context.Context) (err error) { got, err = c.FinishFactor(ctx, f, typed, proof); return err }, func(err error) {
				busy.Set(false)
				if err != nil {
					problem.Set(err.Error())
					code.Set("")
					return
				}
				a.save(c.Cookies()) // the server gave new ones
				codes.Set(strings.Join(got, "\n"))
			})
		}
		ui.Text("Scan this with an authenticator app, or type the key into it.").Style(muted)
		if raw, err := f.PNG(); err == nil {
			if picture, err := ui.DecodeBitmap(raw); err == nil {
				ui.Image(picture).Label("Picture for the app").Style(s.Width(200), s.Height(200), s.AlignSelf(s.Center))
			}
		}
		ui.Text(spacedBy(f.Secret, 4)).Selectable().Label("Key")
		if on {
			if password {
				ui.Field("Your password", func() { ui.TextInput(secret).Password(true) })
			}
			ui.Field("Another code of the app you use now", func() { ui.TextInput(old) }).Description("Not the one from before: wait until it changes, or use a recovery code.")
		}
		ui.Field("Code of the new app", func() { ui.OneTimeCodeInput(code).OnComplete(func(string) { finish() }).Label("Code of the new app") })
		ui.Show(func() bool { return problem.Get() != "" }, func() { ui.Text(problem).Style(warning) })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(shut)
			ui.PrimaryButton("Turn it on").Disabled(func() bool { return busy.Get() || len(code.Get()) < 6 }).OnClick(finish)
		})
	})
}

func spacedBy(text string, n int) string {
	var parts []string
	for part := range slices.Chunk([]byte(text), n) {
		parts = append(parts, string(part))
	}
	return strings.Join(parts, " ")
}

// recovery shows recovery codes, which nobody can read again.
func (a *App) recoveryCodes(text string, done func()) {
	kept := ui.NewSignal(false)
	ui.Text("Keep these recovery codes in a safe place. Each lets you in once when you do not have your phone. They are shown only now.")
	ui.Text(text).Style(code, s.FontSize(13)).Selectable().Label("Recovery codes")
	ui.Row().Style(s.Gap(8)).Children(func() {
		ui.Button("Copy").OnClick(a.copies(text, "The recovery codes are copied"))
		ui.Button("Save as a file").OnClick(func() {
			a.work(func(context.Context) error {
				_, err := a.host.SaveFile("proxcenter-recovery-codes.txt", []byte(text+"\n"))
				return err
			}, func(err error) {
				if err != nil {
					a.notify("The file is not saved: " + err.Error())
				}
			})
		})
	})
	ui.Checkbox(kept, "I have kept them")
	ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Done").Disabled(func() bool { return !kept.Get() }).OnClick(done) })
}

func (a *App) ownSessions() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Session, error) { return c.Sessions(ctx) })
	q := questions()
	ui.Row().Style(s.Gap(8), s.Align(s.Center), wide).Children(func() {
		ui.Column().Style(push).Children(func() { heading("Where you are signed in") })
		ui.Button("Sign out everywhere else").Disabled(func() bool { return len(l.list.Get()) < 2 }).OnClick(func() {
			q.ask("Sign out everywhere else?", "You stay signed in here. Your personal access to Kubernetes clusters ends.", func() {
				a.change("You are signed out everywhere else", func(ctx context.Context, c *client.Client) error { return c.EndOtherSessions(ctx) }, l.again)
			})
		})
	})
	l.shows("Nowhere else.")
	ui.For(l.list, func(v client.Session) string { return v.ID }, func(v client.Session) {
		what := strings.TrimSuffix(cmp.Or(v.Browser, v.Program, "unknown program")+" on "+v.System, " on ")
		ui.Row().Style(s.Gap(12), s.Align(s.Center), wide).Children(func() {
			ui.Column().Style(push).Children(func() {
				ui.Text(what).Style(single)
				ui.Text(cmp.Or(v.IP, "address unknown")+", since "+clock(v.Since)+", last seen "+clock(v.Last)).Style(muted, single)
			})
			if v.Here {
				ui.Text("here").Style(muted)
				return
			}
			ui.Button("Sign out").Label("Sign out " + what).OnClick(func() {
				q.ask("Sign out there?", what+". Your personal access to Kubernetes clusters ends too.", func() {
					a.change("You are signed out there", func(ctx context.Context, c *client.Client) error { return c.EndSession(ctx, v.ID) }, l.again)
				})
			})
		})
	})
}
