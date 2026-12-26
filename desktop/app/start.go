package app

import (
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

var (
	fill    = s.Of(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Stretch))
	middle  = s.Of(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center))
	card    = s.Of(s.Width(360), s.Gap(12), s.Align(s.Stretch))
	title   = s.Of(s.FontSize(22), s.FontWeight(s.Bold))
	muted   = s.Of(s.TextColor(s.Palette.TextMuted))
	warning = s.Of(s.TextColor(s.Palette.Danger))
	code    = s.Of(s.FontSize(11), s.BreakAll(true), s.TextColor(s.Palette.TextMuted))
	buttons = s.Of(s.Gap(8), s.Justify(s.End), s.Align(s.Center))
)

// View is the content of the window.
func (a *App) View() {
	c := ui.Current()
	a.post, a.notify = c.Post, func(text string) { c.Toast(text) }
	var warnings []string
	a.warn = func(text string) {
		warnings = append(warnings, text)
		c.AddToast(ui.Toast{ID: text, Title: text, Type: "error", Timeout: -1, Action: "Close"})
	}
	a.unwarn = func() {
		for _, text := range warnings {
			c.CloseToast(text)
		}
		warnings = nil
	}
	// In the corner, where notices do not cover the buttons of a dialog.
	ui.ToastViewport(func(v ui.Element) {
		v.Style(s.Position(s.Absolute), s.Bottom(12), s.Right(12), s.Align(s.End), s.Gap(8))
	})
	ui.OnCleanup(a.Close)
	type shown struct {
		at     Stage
		tenant string // all pages are of this one
	}
	ui.DynamicOn(func() shown { return shown{a.stage.Get(), a.user.Get().Tenant} }, func(v shown) {
		switch at := v.at; at {
		case Main:
			a.main()
		case Connecting:
			ui.Column().Style(middle, s.Gap(12)).Children(func() {
				ui.Spinner()
				ui.Text("Connecting…").Style(muted)
			})
		default:
			ui.Column().Style(middle).Children(func() {
				ui.Column().Style(card).Children(map[Stage]func(){Server: a.askServer, Trust: a.askTrust, Setup: a.askSetup, SignIn: a.askSignIn, Enroll: a.askEnroll}[at])
			})
		}
	})
	a.start()
}

func (a *App) said() {
	ui.Show(func() bool { return a.problem.Get() != "" }, func() { ui.Text(a.problem).Style(warning) })
}

// ask is the button of a page, and what Enter does.
func (a *App) ask(label string, do func(), others ...func()) {
	ui.Row().Style(buttons).Children(func() {
		ui.Show(a.busy, func() { ui.Spinner() })
		for _, other := range others {
			other()
		}
		ui.PrimaryButton(label).Disabled(a.busy).OnClick(do)
	})
}

func (a *App) other() {
	ui.Button("Other server").Disabled(a.busy).OnClick(a.otherServer)
}

func (a *App) askServer() {
	ui.Text("Connect to ProxCenter").Style(title)
	ui.Field("Server", func() {
		ui.TextInput(a.address).Placeholder("https://proxcenter.example.com").OnSubmit(a.connect).Focus()
	})
	ui.Show(func() bool { return strings.HasPrefix(strings.TrimSpace(a.address.Get()), "http://") }, func() {
		ui.Text("Without https, others on the network can read your password.").Style(warning)
	})
	a.said()
	a.ask("Connect", a.connect)
}

func (a *App) askTrust() {
	ui.Text("Trust this certificate?").Style(title)
	ui.Show(a.changed, func() {
		ui.Text("This is not the certificate you trusted before. Someone may be between you and the server, unless it was replaced.").Style(warning)
	})
	ui.Text("No authority vouches for the certificate of this server. Compare the fingerprint with the one of your server before you go on.")
	ui.Text(func() string { return spaced(a.untrusted.Get()) }).Style(code)
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Trust it").OnClick(a.trust)
		ui.PrimaryButton("Cancel").OnClick(a.otherServer).Focus()
	})
}

// spaced writes a fingerprint as openssl does.
func spaced(hex string) string {
	var parts []string
	for i := 0; i+2 <= len(hex); i += 2 {
		parts = append(parts, strings.ToUpper(hex[i:i+2]))
	}
	return strings.Join(parts, ":")
}

func (a *App) askSetup() {
	ui.Text("Set up ProxCenter").Style(title)
	ui.Text("This server has no users yet. You make the first administrator.").Style(muted)
	ui.Field("Setup token", func() { ui.TextInput(a.token).Focus() }).Description("It is in the log of the server.")
	ui.Field("Name", func() { ui.TextInput(a.name) })
	ui.Field("Email", func() { ui.TextInput(a.email) })
	ui.Field("Password", func() { ui.TextInput(a.password).Password(true).OnSubmit(a.setup) }).Description("At least 8 characters.")
	a.said()
	a.ask("Create administrator", a.setup, a.other)
}

func (a *App) askSignIn() {
	ui.Text("Sign in").Style(title)
	ui.Text(a.address).Style(muted)
	ui.Show(func() bool { return a.options.Get().Local }, func() {
		ui.Show(func() bool { return a.options.Get().LDAP }, func() { ui.Segmented(a.directory, "ProxCenter account", "Directory account") })
		ui.DynamicOn(a.inDirectory, func(yes bool) {
			label := "Email"
			if yes {
				label = "User name"
			}
			ui.Field(label, func() {
				field := ui.TextInput(a.email)
				if a.email.Peek() == "" {
					field.Focus()
				}
			})
		})
		ui.Field("Password", func() {
			field := ui.TextInput(a.password).Password(true).OnSubmit(a.signIn)
			if a.email.Peek() != "" {
				field.Focus()
			}
		})
		ui.Show(a.needCode, func() {
			ui.Field("Code", func() { ui.TextInput(a.code).OnSubmit(a.signIn).Focus() }).Description("From your authenticator app.")
		})
		// The password of a directory is not kept here.
		ui.Show(func() bool { return !a.inDirectory() }, func() { ui.Link("Forgot password?", "").OnClick(a.forgot) })
	})
	ui.Show(func() bool { return a.options.Get().SSO }, func() {
		ui.Button(func() string { return "Sign in with " + a.options.Get().SSOName }).Disabled(a.busy).OnClick(a.signInWith)
	})
	a.said()
	ui.DynamicOn(func() bool { return a.options.Get().Local }, func(local bool) {
		if local {
			a.ask("Sign in", a.signIn, a.other)
		} else {
			ui.Row().Style(buttons).Children(a.other)
		}
	})
}

// forgot opens the page where somebody asks for a link to a new password. It is in
// the browser, because the link in the letter opens there too.
func (a *App) forgot() {
	at := a.client.ForgotPassword()
	ui.Current().OpenURLThen(at, func(err error) {
		if err != nil {
			a.problem.Set("The browser did not open. Go to " + at + " yourself.")
		}
	})
}

func (a *App) askEnroll() {
	ui.Text("Set up a second factor").Style(title)
	ui.Text("Your administrator wants you to use an authenticator app.")
	a.enrolling(false, false, func() { a.leave("") }, func() {
		u := a.user.Peek()
		u.Enroll = false
		a.enter(u)
	})
}
