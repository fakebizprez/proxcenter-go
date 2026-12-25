package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/backend/certs/dns"
	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// server is the page about the ProxCenter server itself.
func (a *App) server() {
	tab := ui.NewSignal(0)
	ui.Row().Style(bar).Children(func() { ui.Text("Server").Style(title) })
	ui.Tabs(tab, "Health", "Servers", "SSH keys", "Certificate", "Encryption", "Log forwarding", "Configuration").Style(s.Padding(0, 12))
	ui.TabPanels(tab, a.health, a.serverList, a.hostKeys, a.certificates, a.encryption, a.forwards, a.configuration).Style(s.Grow(1), s.Align(s.Stretch))
}

func (a *App) health() {
	l := load(a, 30*time.Second, func(ctx context.Context, c *client.Client) ([][2]string, error) {
		v, err := c.Health(ctx)
		if err != nil {
			return nil, err
		}
		out := [][2]string{{"Version", v.Server.Version}, {"Machine", v.Server.Host}, {"Running for", since(v.Server.Uptime)}, {"Memory in use", size(v.Server.Memory)}}
		if d := v.Database; d == nil {
			out = append(out, [2]string{"Database", "It does not answer."})
		} else {
			out = append(out, [2]string{"Database", "PostgreSQL " + d.Version}, [2]string{"Size of the database", size(d.Size)}, [2]string{"Connections to the database", fmt.Sprintf("%d of %d", d.Connections, d.Limit)})
		}
		for _, d := range v.Disks {
			out = append(out, [2]string{"Free on " + d.Path, size(d.Free) + " of " + size(d.Total)})
		}
		return out, nil
	})
	l.shows("")
	ui.Table(l.list, func(v [2]string) string { return v[0] }, []ui.TableColumn{{Title: "What", Width: 260}, {Title: "Value", MinWidth: 200}}, func(v [2]string, col int) {
		ui.Text(v[col]).Style(single)
	}).Label("Health").Style(s.Grow(1))
}

// serverList lists the servers that share the database.
func (a *App) serverList() {
	l := load(a, 5*time.Second, func(ctx context.Context, c *client.Client) ([]client.Server, error) { return c.Servers(ctx) })
	name := func(v client.Server) string { return v.Name }
	chosen, q := ui.NewSignal(""), questions()
	current := ui.NewMemoFunc(func() *client.Server { return pick(l.list.Get(), name, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Hand over to it").Disabled(func() bool { v := current.Get(); return v == nil || v.Leads || !v.Lives }).OnClick(func() {
			v := current.Peek()
			if v == nil {
				return
			}
			to, at := v.Name, v.Address
			text := "The server in charge ends its work now. Running migrations and other work in progress are interrupted and not repeated, so look at the running tasks first."
			if at == "" {
				text += " " + to + " has no address of its own, so this app only finds it if both share one."
			}
			q.ask("Hand over to "+to+"?", text, func() {
				a.change(to+" takes over in a few seconds", func(ctx context.Context, c *client.Client) error { return c.HandOver(ctx, to) }, nil)
			})
		})
		ui.Button("Forget it").Disabled(func() bool { v := current.Get(); return v == nil || v.Lives }).OnClick(func() {
			if v := current.Peek(); v != nil {
				gone := v.Name
				q.ask("Forget "+gone+"?", "It disappears from the list, with its alert. It comes back by itself when it starts again.", func() {
					a.change(gone+" is forgotten", func(ctx context.Context, c *client.Client) error { return c.ForgetServer(ctx, gone) }, l.again)
				})
			}
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No server has announced itself.")
	ui.Table(l.list, name, []ui.TableColumn{{Title: "Server", MinWidth: 150}, {Title: "State", Width: 130}, {Title: "Address", MinWidth: 200}, {Title: "Version", Width: 80}, {Title: "Running since", Width: 150}}, func(v client.Server, col int) {
		state := "stands by"
		switch {
		case v.Leads:
			state = "in charge"
		case !v.Lives:
			state = "does not answer"
		}
		ui.Text([...]string{v.Name, state, cmp.Or(v.Address, "not set"), v.Version, clock(v.Started)}[col]).Style(single)
	}).Select(chosen).RowLabel(name).Label("Servers").Style(s.Grow(1))
}

func (a *App) hostKeys() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.HostKey, error) { return c.HostKeys(ctx) })
	host := func(k client.HostKey) string { return k.Host + " " + k.Type + " " + k.Print }
	chosen, q := ui.NewSignal(""), questions()
	current := ui.NewMemoFunc(func() *client.HostKey { return pick(l.list.Get(), host, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Trust the new key").Disabled(func() bool { k := current.Get(); return k == nil || k.Pending == "" }).OnClick(func() {
			if k := current.Peek(); k != nil {
				host, print := k.Host, k.Pending
				q.ask("Trust the new key of "+host+"?", "It is "+print+". Compare it with the key on the node itself, with: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub. A key that changed without a reason can mean that someone listens in.", func() {
					a.change("The new key is trusted", func(ctx context.Context, c *client.Client) error { return c.ConfirmHostKey(ctx, host, print) }, l.again)
				})
			}
		})
		ui.Button("Forget the key").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			if k := current.Peek(); k != nil {
				host := k.Host
				q.ask("Forget the key of "+host+"?", "ProxCenter refuses the next connection to it until someone trusts the key it shows.", func() {
					a.change("The key is forgotten", func(ctx context.Context, c *client.Client) error { return c.ForgetHostKey(ctx, host) }, l.again)
				})
			}
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("The server has not connected to a node over SSH yet.")
	ui.Table(l.list, host, []ui.TableColumn{{Title: "Node", MinWidth: 150}, {Title: "Key", MinWidth: 260}, {Title: "New key", MinWidth: 160}, {Title: "Trusted by", Width: 160}, {Title: "Last used", Width: 140}}, func(k client.HostKey, col int) {
		text := ui.Text([...]string{k.Host, k.Print, k.Pending, k.By, clock(k.LastUsed)}[col]).Style(single)
		if col == 2 {
			text.Style(s.FontWeight(s.Bold))
		}
	}).Select(chosen).RowLabel(func(k client.HostKey) string { return k.Host }).Label("SSH keys").Style(s.Grow(1))
}

var sources = map[string]string{"self_signed": "made by the server", "uploaded": "brought by a person", "acme": "from an authority"}

func (a *App) certificates() {
	l := load(a, 10*time.Second, func(ctx context.Context, c *client.Client) ([]client.ServerCertificate, error) {
		return c.Certificates(ctx)
	})
	state := load(a, 10*time.Second, func(ctx context.Context, c *client.Client) ([]client.HTTPS, error) {
		v, err := c.HTTPS(ctx)
		return []client.HTTPS{v}, err
	})
	again := func() {
		l.again()
		state.again()
	}
	now := func() (v client.HTTPS, ok bool) {
		if all := state.list.Get(); len(all) > 0 {
			return all[0], true
		}
		return v, false
	}
	id := func(c client.ServerCertificate) string { return c.ID }
	chosen, setting, bringing, q := ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal(false), questions()
	current := ui.NewMemoFunc(func() *client.ServerCertificate { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	const reconnect = "This app will ask you to trust the server again, unless the certificate is one it knows."
	ui.Row().Style(bar).Children(func() {
		ui.Text(func() string {
			v, ok := now()
			switch {
			case !ok:
				return "…"
			case !v.On:
				return "HTTPS is off."
			case !v.Listening:
				return "HTTPS is on, but the port does not open."
			}
			return fmt.Sprintf("HTTPS is open on port %d.", v.Port)
		}).Style(push)
		ui.Button("Set up").Disabled(func() bool { _, ok := now(); return !ok }).OnClick(func() { setting.Set(true) })
	})
	ui.Show(func() bool { v, _ := now(); return len(v.Order.Domains) > 0 }, func() {
		ui.Text(func() string {
			v, _ := now()
			return "Domains for an ordered certificate: " + strings.Join(v.Order.Domains, ", ")
		}).Style(muted, s.Padding(0, 12))
	})
	ui.Show(func() bool { v, _ := now(); return v.Order.Status == "pending" || v.Order.Status == "error" }, func() {
		ui.Text(func() string {
			v, _ := now()
			if v.Order.Status == "pending" {
				return "A certificate is being ordered. This takes some minutes."
			}
			return "The last order failed: " + v.Order.Message
		}).Style(warning, s.Padding(0, 12))
	})
	ui.Show(func() bool { v, _ := now(); return len(v.Wrong) > 0 }, func() {
		ui.Text(func() string {
			v, _ := now()
			return "Addresses in the setup of the server do not fit: " + strings.Join(v.Wrong, ", ")
		}).Style(warning, s.Padding(0, 12))
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Use this one").Disabled(func() bool { c := current.Get(); return c == nil || c.Active }).OnClick(func() {
			if one := current.Peek(); one != nil {
				id := one.ID
				q.ask("Use this certificate?", reconnect, func() {
					a.change("The certificate is in use", func(ctx context.Context, c *client.Client) error { return c.UseCertificate(ctx, id) }, again)
				})
			}
		})
		ui.Button("Make a new one").OnClick(func() {
			q.ask("Make a new certificate and use it?", "The server signs it itself. "+reconnect, func() {
				a.change("The new certificate is in use", func(ctx context.Context, c *client.Client) error { return c.MakeCertificate(ctx) }, again)
			})
		})
		ui.Button("Bring your own").OnClick(func() { bringing.Set(true) })
		ui.Button("Order one").Disabled(func() bool { v, _ := now(); return len(v.Order.Domains) == 0 || v.Order.Status == "pending" }).OnClick(func() {
			v, _ := now()
			q.ask("Order a certificate for "+strings.Join(v.Order.Domains, ", ")+"?", "The authority checks the domains first. When it works, the server uses the new certificate at once.", func() {
				a.change("The order has started", func(ctx context.Context, c *client.Client) error { return c.OrderCertificate(ctx) }, again)
			})
		})
	})
	l.shows("No certificates.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 150}, {Title: "Source", Width: 150}, {Title: "Issuer", MinWidth: 150}, {Title: "Ends", Width: 140}, {Title: "In use", Width: 70}, {Title: "Fingerprint", MinWidth: 160}}, func(c client.ServerCertificate, col int) {
		used := ""
		if c.Active {
			used = "yes"
		}
		ui.Text([...]string{c.Name, cmp.Or(sources[c.Source], c.Source), c.Issuer, clock(c.Until), used, c.Print}[col]).Style(single)
	}).Select(chosen).RowLabel(func(c client.ServerCertificate) string { return c.Name }).Label("Certificates").Style(s.Grow(1))
	a.https(setting, func() client.HTTPS { v, _ := now(); return v }, again)

	ui.Dialog(bringing, func(panel ui.Element) {
		panel.Label("Bring your own certificate").Style(s.Width(560))
		cert, key := ui.NewSignal(""), ui.NewSignal("")
		ui.Text("Bring your own certificate").Style(title)
		ui.Text("Paste both as PEM text. Put the certificate of the server first and those of the authority after it.").Style(muted)
		ui.Field("Certificate", func() { ui.TextArea(cert).Style(s.Height(130)).Focus() })
		ui.Field("Private key", func() { ui.TextArea(key).Style(s.Height(110)) }).Description("The server stores it encrypted and never shows it again.")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { bringing.Set(false) })
			ui.PrimaryButton("Use it").Disabled(func() bool { return !strings.Contains(cert.Get(), "BEGIN") || !strings.Contains(key.Get(), "BEGIN") }).OnClick(func() {
				cert, key := cert.Peek(), key.Peek()
				bringing.Set(false)
				a.change("The certificate is in use", func(ctx context.Context, c *client.Client) error { return c.BringCertificate(ctx, cert, key) }, again)
			})
		})
	})
}

// dnsLabels names the fields of the providers.
var dnsLabels = map[string]string{"apiUrl": "Address of its API", "apiKey": "API key", "serverId": "Server id", "server": "Server", "keyName": "Name of the key", "keyAlgorithm": "Kind of key", "keySecret": "Key", "zone": "Zone",
	"username": "User", "password": "Password", "subdomain": "Subdomain"}

// https is the dialog for how the server is reached.
func (a *App) https(open *ui.Signal[bool], now func() client.HTTPS, done func()) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Set up HTTPS").Style(s.Width(560), s.MaxWidth(560))
		v := ui.Untrack(now)
		leasts := []string{"TLSv1.2", "TLSv1.3"}
		on, redirect, least := ui.NewSignal(v.On), ui.NewSignal(v.Redirect), ui.NewSignal(max(slices.Index(leasts, v.Least), 0))
		domains, email, directory := ui.NewSignal(strings.Join(v.Order.Domains, ", ")), ui.NewSignal(v.Order.Email), ui.NewSignal(v.Order.Directory)
		way := ui.NewSignal(0)
		if v.Order.ByDNS {
			way.Set(1)
		}
		provider := ui.NewSignal(cmp.Or(v.Order.Provider, dns.Providers[0].ID))
		fields := map[string]*ui.Signal[string]{}
		for _, p := range dns.Providers {
			for _, f := range p.Fields {
				value := ""
				if p.ID == v.Order.Provider {
					value = v.Order.Fields[f.Key]
				}
				fields[p.ID+" "+f.Key] = ui.NewSignal(value)
			}
		}
		ui.Text("Set up HTTPS").Style(title)
		ui.Checkbox(on, "Open the server over HTTPS")
		ui.Checkbox(redirect, "Send people who come over plain HTTP to HTTPS")
		ui.Field("Oldest version allowed", func() { ui.Segmented(least, "TLS 1.2", "TLS 1.3") })
		ui.Text("Certificates from an authority").Style(s.FontWeight(s.Bold))
		ui.Field("Domains, with commas between them", func() { ui.TextInput(domains).Placeholder("none") })
		beside(func() { ui.Field("Your e-mail", func() { ui.TextInput(email) }) }, func() { ui.Field("Address of the authority", func() { ui.TextInput(directory) }) })
		ui.Segmented(way, "Prove a domain over HTTP", "Through its name server")
		ui.DynamicOn(func() string {
			if way.Get() == 0 {
				return ""
			}
			return provider.Get()
		}, func(id string) {
			p := dns.Find(id)
			if p == nil {
				ui.Text("The authority must reach this server on port 80 from the internet.").Style(muted)
				return
			}
			var ids []string
			for _, p := range dns.Providers {
				ids = append(ids, p.ID)
			}
			ui.Field("Name server", func() {
				ui.SelectNamed(provider, ids, func(id string) string { return dns.Find(id).Label }).Style(s.Width(s.Fill))
			})
			var inputs []func()
			for _, f := range p.Fields {
				inputs = append(inputs, func() {
					ui.Field(cmp.Or(dnsLabels[f.Key], f.Key), func() {
						text := ui.TextInput(fields[p.ID+" "+f.Key]).Password(f.Secret)
						if _, set := v.Order.Fields[f.Key]; set && f.Secret && p.ID == v.Order.Provider {
							text.Placeholder("stays as it is")
						}
					})
				})
			}
			for pair := range slices.Chunk(inputs, 2) {
				beside(pair...)
			}
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(false) })
			ui.PrimaryButton("Save").OnClick(func() {
				next := v
				next.On, next.Redirect, next.Least = on.Peek(), redirect.Peek(), leasts[least.Peek()]
				next.Order.Domains = strings.FieldsFunc(domains.Peek(), func(r rune) bool { return strings.ContainsRune(", ;\n", r) })
				next.Order.Email, next.Order.Directory, next.Order.ByDNS = strings.TrimSpace(email.Peek()), strings.TrimSpace(directory.Peek()), way.Peek() == 1
				if next.Order.ByDNS {
					next.Order.Provider, next.Order.Fields = provider.Peek(), map[string]string{}
					for _, f := range dns.Find(next.Order.Provider).Fields {
						next.Order.Fields[f.Key] = strings.TrimSpace(fields[next.Order.Provider+" "+f.Key].Peek())
					}
				}
				open.Set(false)
				a.change("HTTPS is set up", func(ctx context.Context, c *client.Client) error { return c.SetHTTPS(ctx, next) }, done)
			})
		})
	})
}

func (a *App) encryption() {
	l := load(a, 10*time.Second, func(ctx context.Context, c *client.Client) ([]client.Encryption, error) {
		v, err := c.Encryption(ctx)
		return []client.Encryption{v}, err
	})
	q, shown := questions(), ui.NewSignal("") // a recovery key, only while its dialog is open
	state := func() (v client.Encryption, ok bool) {
		if all := l.list.Get(); len(all) > 0 {
			return all[0], true
		}
		return v, false
	}
	ready := func() bool { _, ok := state(); return ok }
	ui.Show(func() bool { return !ready() }, func() { l.shows("") })
	ui.Show(ready, func() {
		ui.Column().Style(s.Padding(12), s.Gap(12), s.MaxWidth(640)).Children(func() {
			ui.Text("ProxCenter stores passwords and tokens encrypted.")
			ui.Text(func() string {
				v, _ := state()
				return "The key that protects the others comes from: " + cmp.Or(map[string]string{"appsecret": "the secret in the setup of the server.", "file": "a file on the server."}[v.Provider.Kind], v.Provider.Kind+", a key service.")
			})
			ui.Text(func() string {
				v, _ := state()
				text := "Every stored password uses the newest key."
				if v.Moving() {
					text = "Stored passwords are moving to the newest key. This takes a minute or two."
				}
				if n := v.Left["unreadable"]; n > 0 {
					text += fmt.Sprintf(" Passwords that cannot be read with any key: %d.", n)
				}
				return text
			})
			ui.Row().Children(func() {
				ui.Button("Make a new key").Disabled(func() bool { v, _ := state(); return v.Moving() }).OnClick(func() {
					q.ask("Make a new encryption key?", "All stored passwords move to it in the background. Nothing stops working meanwhile.", func() {
						a.change("A new key is in use", func(ctx context.Context, c *client.Client) error { return c.NewKey(ctx) }, l.again)
					})
				})
			})
			ui.Text("Recovery key").Style(s.FontWeight(s.Bold))
			ui.Text(func() string {
				if v, _ := state(); v.RecoveryKey {
					return "There is a recovery key. It brings the passwords back when the server lost its own key."
				}
				return "There is no recovery key. Without one, the stored passwords are gone when the server loses its key."
			})
			ui.Row().Children(func() {
				ui.Button(func() string {
					if v, _ := state(); v.RecoveryKey {
						return "Replace the recovery key"
					}
					return "Make a recovery key"
				}).OnClick(func() {
					v, _ := state()
					create := func() {
						c := a.client
						var key string
						a.work(func(ctx context.Context) (err error) { key, err = c.RecoveryKey(ctx, v.RecoveryKey); return err }, func(err error) {
							if err != nil {
								a.notify(err.Error())
								return
							}
							shown.Set(key)
							l.again()
						})
					}
					if v.RecoveryKey {
						q.ask("Replace the recovery key?", "The one you have stops working at once.", create)
						return
					}
					create()
				})
			})
		})
	})
	ui.DialogFor(shown, func(key string, panel ui.Element) {
		panel.Label("Your recovery key").Style(s.Width(520))
		ui.Text("Your recovery key").Style(title)
		ui.Text("It is shown only now. Keep it outside of this server, such as in your password manager.").Style(warning)
		ui.Text(key).Selectable().Label("Recovery key")
		ui.Row().Style(buttons).Children(func() {
			ui.PrimaryButton("I have kept it").OnClick(func() { shown.Set("") })
		})
	})
}

func (a *App) forwards() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Forward, error) { return c.Forwards(ctx) })
	id := func(f client.Forward) string { return f.ID }
	chosen, editing, q := ui.NewSignal(""), ui.NewSignal[*client.Forward](nil), questions()
	current := ui.NewMemoFunc(func() *client.Forward { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Add a syslog server").OnClick(func() {
			f := client.Forward{On: true, Port: 514, Transport: "udp", Format: "rfc5424", Framing: "newline", Facility: 13, Categories: []string{}}
			f.TLS.Verify = true
			editing.Set(&f)
		})
		ui.Button("Change").Disabled(none).OnClick(func() {
			if f := current.Peek(); f != nil {
				one := *f
				editing.Set(&one)
			}
		})
		ui.Button("Delete").Disabled(none).OnClick(func() {
			if f := current.Peek(); f != nil {
				one, all := *f, slices.Clone(l.list.Peek())
				q.ask("Stop sending to “"+one.Name+"”?", "It gets no more lines of the audit log.", func() {
					a.change("“"+one.Name+"” is deleted", func(ctx context.Context, c *client.Client) error {
						return c.SetForwards(ctx, slices.DeleteFunc(all, func(f client.Forward) bool { return f.ID == one.ID }))
					}, l.again)
				})
			}
		})
		ui.Text("Each line of the audit log goes to these syslog servers.").Style(muted, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("The audit log is not sent anywhere.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 130}, {Title: "Server", MinWidth: 170}, {Title: "Used", Width: 60}, {Title: "Sent", Width: 70, Align: s.End}, {Title: "Lost", Width: 70, Align: s.End}, {Title: "Last problem", MinWidth: 200}}, func(f client.Forward, col int) {
		used := "yes"
		if !f.On {
			used = "no"
		}
		ui.Text([...]string{f.Name, fmt.Sprintf("%s:%d, %s", f.Host, f.Port, f.Transport), used, itoa(f.Sent), itoa(f.Lost), f.Error}[col]).Style(single)
	}).Select(chosen).RowLabel(func(f client.Forward) string { return f.Name }).Label("Syslog servers").Style(s.Grow(1))

	ui.DialogFor(editing, func(f *client.Forward, panel ui.Element) {
		panel.Label("Syslog server").Style(s.Width(480))
		ways, forms := []string{"udp", "tcp", "tls"}, []string{"rfc5424", "rfc3164", "cef"}
		name, host, port, on := ui.NewSignal(f.Name), ui.NewSignal(f.Host), ui.NewSignal(itoa(f.Port)), ui.NewSignal(f.On)
		way, form := ui.NewSignal(max(slices.Index(ways, f.Transport), 0)), ui.NewSignal(max(slices.Index(forms, f.Format), 0))
		verify, ca := ui.NewSignal(f.TLS.Verify), ui.NewSignal(f.TLS.CA)
		read := func() (client.Forward, error) {
			out := *f
			number, err := strconv.Atoi(strings.TrimSpace(port.Peek()))
			if err != nil {
				return out, errors.New("The port must be a number")
			}
			out.Name, out.Host, out.Port, out.On = strings.TrimSpace(name.Peek()), strings.TrimSpace(host.Peek()), number, on.Peek()
			out.Transport, out.Format, out.TLS.Verify, out.TLS.CA = ways[way.Peek()], forms[form.Peek()], verify.Peek(), ca.Peek()
			return out, nil
		}
		heading := "Add a syslog server"
		if f.ID != "" {
			heading = "Change the syslog server"
		}
		ready := func() bool { return strings.TrimSpace(name.Get()) != "" && strings.TrimSpace(host.Get()) != "" }
		ui.Text(heading).Style(title)
		ui.Field("Name", func() { ui.TextInput(name).Focus() })
		beside(func() { ui.Field("Server", func() { ui.TextInput(host) }) }, func() { ui.Field("Port", func() { ui.TextInput(port) }) })
		ui.Segmented(way, "UDP", "TCP", "TLS")
		ui.Segmented(form, "RFC 5424", "RFC 3164", "CEF")
		ui.Show(func() bool { return way.Get() == 2 }, func() {
			ui.Checkbox(verify, "Check its certificate")
			ui.Field("Its authority, as PEM", func() {
				ui.TextArea(ca).Placeholder("Empty for the authorities of the system").Style(s.Height(70))
			})
		})
		ui.Checkbox(on, "Send to it")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Send a test line").Disabled(func() bool { return !ready() }).OnClick(func() {
				one, err := read()
				if err != nil {
					a.notify(err.Error())
					return
				}
				a.change("The test line was sent", func(ctx context.Context, c *client.Client) error { return c.TryForward(ctx, one) }, nil)
			})
			ui.Box().Style(push)
			ui.Button("Cancel").OnClick(func() { editing.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return !ready() }).OnClick(func() {
				one, err := read()
				if err != nil {
					a.notify(err.Error())
					return
				}
				all := slices.Clone(l.list.Peek())
				if i := slices.IndexFunc(all, func(f client.Forward) bool { return one.ID != "" && f.ID == one.ID }); i >= 0 {
					all[i] = one
				} else {
					all = append(all, one)
				}
				editing.Set(nil)
				a.change("“"+one.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SetForwards(ctx, all) }, l.again)
			})
		})
	})
}

// shortest is the length a passphrase needs.
const shortest = 12

// upload is a file the user picked, and what the server found in it.
type upload struct {
	name    string
	content []byte
}

func (a *App) configuration() {
	exporting := ui.NewSignal(false)
	picked := ui.NewSignal[*upload](nil)
	ui.Column().Style(s.Padding(12), s.Gap(12), s.MaxWidth(640)).Children(func() {
		ui.Text("Save the configuration").Style(s.FontWeight(s.Bold))
		ui.Text("The file holds clusters, users, roles, settings and every stored password. It is encrypted with a passphrase that you choose. Without the passphrase nobody can open it, and nobody can bring it back.")
		ui.Row().Children(func() { ui.Button("Save to a file").OnClick(func() { exporting.Set(true) }) })
		ui.Text("Restore a configuration").Style(s.FontWeight(s.Bold))
		ui.Text("This replaces the whole configuration of the server with the one in the file. What was changed since then is lost.")
		ui.Row().Children(func() {
			ui.Button("Choose a file").OnClick(func() {
				var got upload
				a.work(func(context.Context) (err error) { got.name, got.content, err = a.host.OpenFile(); return err }, func(err error) {
					if err != nil {
						a.notify("The file did not open: " + err.Error())
					} else if got.name != "" {
						picked.Set(&got)
					}
				})
			})
		})
	})
	ui.Dialog(exporting, func(panel ui.Element) {
		panel.Label("Save the configuration").Style(s.Width(440))
		one, two := ui.NewSignal(""), ui.NewSignal("")
		problem := func() string {
			switch {
			case len([]rune(one.Get())) < shortest:
				return fmt.Sprintf("Use at least %d characters.", shortest)
			case one.Get() != two.Get():
				return "The two are not the same."
			}
			return ""
		}
		ui.Text("Choose a passphrase").Style(title)
		ui.Field("Passphrase", func() { ui.TextInput(one).Password(true).Focus() })
		ui.Field("The same again", func() { ui.TextInput(two).Password(true) })
		ui.Text(problem).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { exporting.Set(false) })
			ui.PrimaryButton("Save").Disabled(func() bool { return problem() != "" }).OnClick(func() {
				pass, c := one.Peek(), a.client
				exporting.Set(false)
				saved := false
				a.work(func(ctx context.Context) error {
					file, err := c.Export(ctx, pass)
					if err == nil {
						saved, err = a.host.SaveFile("proxcenter-"+time.Now().Format("2006-01-02")+".json", file)
					}
					return err
				}, func(err error) {
					if err != nil {
						a.notify(err.Error())
					} else if saved {
						a.notify("The configuration is saved")
					}
				})
			})
		})
	})
	ui.DialogFor(picked, func(file *upload, panel ui.Element) {
		panel.Label("Restore a configuration").Style(s.Width(480))
		pass, sure := ui.NewSignal(""), ui.NewSignal("")
		found, wrong := ui.NewSignal[*client.Exported](nil), ui.NewSignal("")
		look := func() {
			phrase, c := pass.Peek(), a.client
			wrong.Set("")
			var got client.Exported
			a.work(func(ctx context.Context) (err error) { got, err = c.Inspect(ctx, file.content, phrase); return err }, func(err error) {
				switch {
				case err != nil:
					wrong.Set(err.Error())
				case got.Compatibility == "newer":
					wrong.Set("The file comes from a newer version of ProxCenter. Update this server first.")
				default:
					found.Set(&got)
				}
			})
		}
		ui.Text("Restore “" + file.name + "”").Style(title)
		ui.DynamicOn(found.Get, func(v *client.Exported) {
			if v == nil {
				ui.Field("Its passphrase", func() { ui.TextInput(pass).Password(true).OnSubmit(look).Focus() })
				ui.Text(wrong).Style(warning)
				ui.Row().Style(buttons).Children(func() {
					ui.Button("Cancel").OnClick(func() { picked.Set(nil) })
					ui.PrimaryButton("Look into it").Disabled(func() bool { return pass.Get() == "" }).OnClick(look)
				})
				return
			}
			rows := 0
			for _, one := range v.Sections {
				rows += one.Rows
			}
			made := v.Created
			if at, err := time.Parse(time.RFC3339, v.Created); err == nil {
				made = clock(at)
			}
			text := fmt.Sprintf("It was made on %s and holds %d entries.", made, rows)
			if v.Compatibility == "unknown" {
				text += " The server cannot tell whether its version fits."
			}
			ui.Text(text)
			ui.Text("Everything that is set up on this server now is replaced. You may have to sign in again, with a user from the file.").Style(warning)
			ui.Field("Type replace to go on", func() { ui.TextInput(sure).Focus() })
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Cancel").OnClick(func() { picked.Set(nil) })
				ui.Button("Replace everything").Disabled(func() bool { return strings.TrimSpace(sure.Get()) != "replace" }).OnClick(func() {
					phrase := pass.Peek()
					picked.Set(nil)
					a.change("The configuration is restored", func(ctx context.Context, c *client.Client) error { return c.Import(ctx, file.content, phrase) }, func() { a.refresh(true) })
				})
			})
		})
	})
}
