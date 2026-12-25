package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var platforms = map[string]string{"pve": "Proxmox VE", "pbs": "Backup Server", "vmware": "VMware", "hyperv": "Hyper-V", "nutanix": "Nutanix", "xcpng": "XCP-ng"}

func (a *App) connections() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Connection, error) { return c.Connections(ctx) })
	q := questions()
	chosen, adding, checked := ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal(client.Connection{})
	joining, tried, changing := ui.NewSignal(false), ui.NewSignal(client.Connection{}), ui.NewSignal(client.Connection{})
	id := func(v client.Connection) string { return v.ID }
	current := ui.NewMemoFunc(func() *client.Connection { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	again := func() {
		l.again()
		a.refresh(true)
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text("Connections").Style(title)
		ui.Box().Style(push)
		ui.Button("Add a server").OnClick(func() { adding.Set(true) })
		ui.Button("Add another platform").OnClick(func() { joining.Set(true) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Check").Disabled(func() bool { v := current.Get(); return v == nil || v.Kind != "pve" && !v.Source() }).OnClick(func() {
			switch v := current.Peek(); {
			case v == nil:
			case v.Source():
				tried.Set(*v)
			default:
				checked.Set(*v)
			}
		})
		ui.Button("Change").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			if v := current.Peek(); v != nil {
				changing.Set(*v)
			}
		})
		ui.Button("Remove").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			if v := current.Peek(); v != nil {
				id, name := v.ID, v.Name
				q.ask("Remove “"+name+"”?", "ProxCenter forgets it, with its credentials. Nothing changes on the server itself.", func() {
					a.change("“"+name+"” is removed", func(ctx context.Context, c *client.Client) error { return c.Disconnect(ctx, id) }, again)
				})
			}
		})
	})
	l.shows("No connections. Add your first cluster.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 140}, {Title: "Kind", Width: 130}, {Title: "Address", MinWidth: 220}, {Title: "Certificate", Width: 110}, {Title: "SSH", Width: 70}, {Title: "Added", Width: 150}}, func(v client.Connection, col int) {
		certificate, ssh := "checked", "no"
		if v.Insecure {
			certificate = "not checked"
		}
		if v.SSH {
			ssh = "yes"
		}
		ui.Text([...]string{v.Name, platform(v), v.Address, certificate, ssh, clock(v.Created)}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v client.Connection) string { return v.Name }).Label("Connections").Style(s.Grow(1))
	a.connecting(adding, again)
	a.checking(checked)
	a.joiningSource(joining, func(v client.Connection) {
		again()
		tried.Set(v)
	})
	a.trying(tried)
	a.changing(changing, again)
}

// connecting is the dialog that adds a cluster or a Backup Server. It asks about
// the certificate before the token is sent.
func (a *App) connecting(open *ui.Signal[bool], done func()) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Add a server").Style(s.Width(480), s.MaxWidth(480))
		kind, login := ui.NewSignal(0), ui.NewSignal(0)
		name, address, token := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
		user, key, secret := ui.NewSignal("root"), ui.NewSignal(""), ui.NewSignal("")
		busy, problem := ui.NewSignal(false), ui.NewSignal("")
		asked := ui.NewSignal[*client.Unconfirmed](nil)
		c := ui.Current()

		connect := func(confirmed string) {
			if busy.Peek() {
				return
			}
			n := client.NewConnection{Name: strings.TrimSpace(name.Peek()), Kind: []string{"pve", "pbs"}[kind.Peek()], Address: withPort(address.Peek(), kind.Peek()), Token: strings.TrimSpace(token.Peek()), Confirmed: confirmed, User: strings.TrimSpace(user.Peek())}
			if kind.Peek() == 0 {
				switch login.Peek() {
				case 1:
					n.Key = key.Peek()
				case 2:
					n.Password = secret.Peek()
				}
			}
			busy.Set(true)
			problem.Set("")
			on := a.client
			a.work(func(ctx context.Context) error { return on.Connect(ctx, n) }, func(err error) {
				if client.SignedOut(err) {
					a.leave(sessionOver)
					return
				}
				if err == nil {
					a.notify("“" + n.Name + "” is added")
					done()
				}
				c.Post(func() { // nothing happens when the dialog was closed meanwhile
					busy.Set(false)
					var no *client.Unconfirmed
					switch {
					case err == nil:
						open.Set(false)
					case errors.As(err, &no):
						asked.Set(no)
					default:
						asked.Set(nil)
						problem.Set(err.Error())
					}
				})
			})
		}
		ready := func() bool {
			return !busy.Get() && strings.TrimSpace(name.Get()) != "" && strings.TrimSpace(address.Get()) != "" && strings.Contains(token.Get(), "!") &&
				(kind.Get() == 1 || login.Get() == 0 || login.Get() == 1 && key.Get() != "" || login.Get() == 2 && secret.Get() != "")
		}
		ui.DynamicOn(asked.Get, func(no *client.Unconfirmed) {
			if no != nil {
				confirming(no, "Trust it and add", busy, func() { asked.Set(nil) }, func() { connect(no.Fingerprint) })
				return
			}
			ui.Text("Add a server").Style(title)
			ui.Segmented(kind, "Proxmox VE", "Backup Server")
			ui.Field("Name", func() { ui.TextInput(name).Focus() })
			ui.Field("Address", func() { ui.TextInput(address) }).Description("Of one node, such as pve1.example.com.")
			ui.Field("API token", func() { ui.TextInput(token).Password(true) }).Description("Its id and secret, such as root@pam!proxcenter=0123-4567.")
			ui.Show(func() bool { return kind.Get() == 0 }, func() {
				ui.Text("SSH, for what the API cannot do").Style(muted)
				ui.Segmented(login, "Without", "With a key", "With a password")
				ui.Show(func() bool { return login.Get() > 0 }, func() {
					ui.Field("User", func() { ui.TextInput(user) })
				})
				ui.Show(func() bool { return login.Get() == 1 }, func() {
					ui.Field("Private key", func() { ui.TextArea(key).Style(s.Height(80), s.Width(s.Fill)) })
				})
				ui.Show(func() bool { return login.Get() == 2 }, func() {
					ui.Field("Password", func() { ui.TextInput(secret).Password(true) })
				})
			})
			ui.Show(func() bool { return problem.Get() != "" }, func() { ui.Text(problem).Style(warning) })
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Cancel").OnClick(func() { open.Set(false) })
				ui.PrimaryButton("Add").Disabled(func() bool { return !ready() }).OnClick(func() { connect("") })
			})
		})
	})
}

// withPort completes an address with https and the port of its kind.
func withPort(address string, kind int) string {
	address = strings.TrimRight(strings.TrimSpace(address), "/")
	if !strings.Contains(address, "://") {
		address = "https://" + address
	}
	if u, err := url.Parse(address); err == nil && u.Port() == "" && u.Path == "" && u.Host != "" {
		address += []string{":8006", ":8007"}[kind]
	}
	return address
}

// confirming asks whether a certificate is the right one.
func confirming(no *client.Unconfirmed, yes string, busy *ui.Signal[bool], back, trust func()) {
	ui.Text("Trust this certificate?").Style(title)
	shown := no.Shown
	ui.Text("No authority vouches for the certificate of this server, so the token was not sent. Compare the fingerprint with the one the server shows under Certificates.")
	ui.Text(fmt.Sprintf("%s, made by %s, good until %s", cmp.Or(shown.Name, no.Address), cmp.Or(shown.Issuer, "nobody known"), first(strings.Split(shown.Ends, "T")))).Style(muted)
	ui.Text(spaced(strings.ReplaceAll(no.Fingerprint, ":", ""))).Style(code).Label("Fingerprint")
	ui.Row().Style(buttons).Children(func() {
		ui.Button(yes).Disabled(busy.Get).OnClick(trust)
		ui.PrimaryButton("Back").OnClick(back).Focus()
	})
}

var (
	probes   = map[string]string{"api": "Answer", "tls": "Certificate", "privileges": "Rights of the token", "version": "Version", "clock": "Clock", "quorum": "Quorum", "ssh": "SSH"}
	verdicts = map[string]string{"ok": "good", "warn": "look at it", "fail": "wrong", "skip": "not checked"}
)

// checking is the dialog that shows the check of a cluster.
func (a *App) checking(opened *ui.Signal[client.Connection]) {
	ui.DialogFor(opened, func(v client.Connection, panel ui.Element) {
		panel.Label("Check").Style(s.Width(720), s.MaxWidth(720))
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Finding, error) { return c.Check(ctx, v.ID) })
		ui.Text("Check of “" + v.Name + "”").Style(title)
		l.shows("Nothing was found.")
		ui.Table(l.list, func(f client.Finding) string { return f.ID }, []ui.TableColumn{{Title: "What", Width: 150}, {Title: "Result", Width: 100}, {Title: "Found", MinWidth: 380}}, func(f client.Finding, col int) {
			text := ui.Text([...]string{cmp.Or(probes[f.Probe], f.Probe), cmp.Or(verdicts[f.Status], f.Status), found(f)}[col]).Style(single)
			if col == 1 && f.Status == "fail" {
				text.Style(warning)
			}
		}).RowLabel(func(f client.Finding) string { return f.ID }).Label("Check").Style(s.Height(320), s.Width(s.Fill))
		if v.SSH {
			heading("SSH")
			a.tryingSSH(v.ID)
		}
		ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(func() { opened.Set(client.Connection{}) }) })
	})
}

// found lists the facts of a finding.
func found(f client.Finding) string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(f.Facts)) {
		if v := f.Facts[name]; v != nil && v != "" {
			out = append(out, name+": "+strings.Join(strings.Fields(fmt.Sprint(v)), " "))
		}
	}
	return strings.Join(out, ", ")
}
