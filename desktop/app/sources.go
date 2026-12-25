package app

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// platform names what a connection leads to.
func platform(v client.Connection) string {
	switch v.Kind + " " + v.Way {
	case client.VMware + " vcenter":
		return "VMware vCenter"
	case client.VMware + " esxi":
		return "VMware ESXi"
	case client.XCPng + " xo":
		return "Xen Orchestra"
	}
	return cmp.Or(platforms[v.Kind], v.Kind)
}

// sourceKind is another platform as the form for a new one asks for it.
type sourceKind struct {
	kind, way, name    string
	user, address, how string
}

var sourceKinds = []sourceKind{
	{client.VMware, "esxi", "VMware ESXi", "root", "esx1.example.com", "A single host. With a vCenter, add that instead."},
	{client.VMware, "vcenter", "VMware vCenter", "administrator@vsphere.local", "vcenter.example.com", "All hosts of the vCenter come with it."},
	{client.HyperV, "", "Hyper-V", "Administrator", "hyperv1.example.com", "The host needs WinRM with basic sign-in, and a share with the folder of its disks."},
	{client.Nutanix, "", "Nutanix", "admin", "prism.example.com:9440", "The address of Prism Central."},
	{client.XCPng, "xapi", "XCP-ng pool", "root", "xcp1.example.com", "The address of the pool master. Machines can come over while they run."},
	{client.XCPng, "xo", "Xen Orchestra", "admin@admin.net", "xo.example.com", "Machines can only come over while they are off. Add the pool itself to avoid that."},
}

func secured(address string) string {
	address = strings.TrimRight(strings.TrimSpace(address), "/")
	if address != "" && !strings.Contains(address, "://") {
		address = "https://" + address
	}
	return address
}

// login is the part of a form that asks how to sign in over SSH.
type login struct {
	way                             *ui.Signal[int] // 0 for none, 1 with a key, 2 with a password
	user, port, key, phrase, secret *ui.Signal[string]
	was                             client.Settings
}

func newLogin(was client.Settings) *login {
	way := 0
	if was.SSH {
		way = max(1+slices.Index([]string{"key", "password"}, was.SSHMethod), 0)
	}
	port := ""
	if was.SSHPort != 0 && was.SSHPort != 22 {
		port = itoa(was.SSHPort)
	}
	return &login{ui.NewSignal(way), ui.NewSignal(cmp.Or(was.SSHUser, "root")), ui.NewSignal(port), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), was}
}

// value returns what the user chose, and what is wrong with it.
func (l *login) value() (v client.SSH, problem string) {
	way := l.way.Get()
	if way == 0 {
		return v, ""
	}
	v = client.SSH{On: true, User: strings.TrimSpace(l.user.Get()), Method: []string{"key", "password"}[way-1]}
	port, ok := whole(l.port.Get())
	if port != nil {
		v.Port = *port
	}
	stored := l.was.SSH && l.was.SSHMethod == v.Method
	if way == 1 {
		v.Key, v.Phrase = strings.TrimSpace(l.key.Get()), l.phrase.Get()
	} else {
		v.Password = l.secret.Get()
	}
	switch {
	case v.User == "":
		problem = "Fill in the user for SSH."
	case !ok || v.Port < 0 || v.Port > 65535:
		problem = "The port for SSH is a number up to 65535."
	case way == 1 && v.Key == "" && !(stored && l.was.HasKey):
		problem = "Paste the private key for SSH."
	case way == 2 && v.Password == "" && !(stored && l.was.HasSecret):
		problem = "Fill in the password for SSH."
	}
	return v, problem
}

func (l *login) view(why string) {
	ui.Text(why).Style(muted)
	ui.Segmented(l.way, "Without", "With a key", "With a password").Label("SSH")
	ui.Show(func() bool { return l.way.Get() > 0 }, func() {
		beside(entry("User for SSH", l.user), func() { ui.Field("Port for SSH", func() { ui.TextInput(l.port).Placeholder("22") }) })
	})
	kept := func(has bool) string {
		if has {
			return "stays as it is"
		}
		return ""
	}
	ui.Show(func() bool { return l.way.Get() == 1 }, func() {
		ui.Field("Private key", func() { ui.TextArea(l.key).Placeholder(kept(l.was.HasKey)).Style(s.Height(64), wide) })
		ui.Field("Passphrase of the key", func() { ui.TextInput(l.phrase).Password(true).Placeholder(cmp.Or(kept(l.was.HasSecret), "none")) })
	})
	ui.Show(func() bool { return l.way.Get() == 2 }, func() {
		ui.Field("Password for SSH", func() { ui.TextInput(l.secret).Password(true).Placeholder(kept(l.was.HasSecret)) })
	})
}

const (
	whyESXi  = "SSH on the host. The ways “Live” and “Start first” need it, and so does giving a Windows the drivers of Proxmox."
	noChecks = "Without this check, someone between the two could read the password."
	noTLS    = "With http the password crosses the network in the clear. Use https if the host has it."
)

// joiningSource is the dialog that adds another platform.
func (a *App) joiningSource(open *ui.Signal[bool], done func(client.Connection)) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Add another platform").Style(s.Width(520), s.MaxWidth(520))
		names := make([]client.Named, len(sourceKinds))
		for i, k := range sourceKinds {
			names[i] = client.Named{ID: itoa(i), Name: k.name}
		}
		at := ui.NewSignal("0")
		kind := func() sourceKind { i, _ := strconv.Atoi(at.Get()); return sourceKinds[i] }
		name, address, user, secret := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(sourceKinds[0].user), ui.NewSignal("")
		center, share, checks := ui.NewSignal(""), ui.NewSignal("VMs"), ui.NewSignal(true)
		ssh, busy, problem := newLogin(client.Settings{}), ui.NewSignal(false), ui.NewSignal("")
		ui.Watch(func() string { return kind().user }, func(is, was string) {
			if user.Peek() == was { // the user did not choose another
				user.Set(is)
			}
		})
		wanted := func() (n client.NewSource, wrong string) {
			k := kind()
			n = client.NewSource{Name: strings.TrimSpace(name.Get()), Kind: k.kind, Way: k.way, Address: secured(address.Get()), User: strings.TrimSpace(user.Get()), Password: secret.Get(), Insecure: !checks.Get()}
			if k.way == "vcenter" {
				n.Datacenter = strings.TrimSpace(center.Get())
			}
			if k.kind == client.HyperV {
				n.Share = strings.TrimSpace(share.Get())
			}
			if k.way == "esxi" {
				n.SSH, wrong = ssh.value()
			}
			if n.Name == "" || n.Address == "" || n.User == "" || n.Password == "" {
				wrong = "Fill in the name, the address, the user and the password."
			}
			return n, wrong
		}
		ui.Text("Add another platform").Style(title)
		choice("Platform", at, func() []client.Named { return names })()
		ui.Text(func() string { return kind().how }).Style(muted)
		beside(func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) }, func() {
			ui.Field("Address", func() { ui.TextInput(address).Placeholder(func() string { return kind().address }) })
		})
		beside(entry("User", user), func() { ui.Field("Password", func() { ui.TextInput(secret).Password(true) }) })
		ui.Show(func() bool { return kind().way == "vcenter" }, func() {
			ui.Field("Datacenter", func() { ui.TextInput(center).Placeholder("found by itself") })
		})
		ui.Show(func() bool { return kind().kind == client.HyperV }, func() {
			ui.Field("Name of the share", func() { ui.TextInput(share) }).Description("Windows shares the folder with the disks under it. It cannot be changed later.")
		})
		ui.Checkbox(checks, "Check its certificate")
		ui.Text(func() string {
			switch {
			case strings.HasPrefix(strings.ToLower(strings.TrimSpace(address.Get())), "http://"):
				return noTLS
			case !checks.Get():
				return noChecks
			}
			return ""
		}).Style(warning)
		ui.Show(func() bool { return kind().way == "esxi" }, func() { ssh.view(whyESXi) })
		ui.Text(func() string { _, wrong := wanted(); return wrong }).Style(muted)
		ui.Show(func() bool { return problem.Get() != "" }, func() { ui.Text(problem).Style(warning) })
		c := ui.Current()
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(false) })
			ui.PrimaryButton("Add").Disabled(func() bool { _, wrong := wanted(); return busy.Get() || wrong != "" }).OnClick(func() {
				n := ui.Untrack(func() client.NewSource { n, _ := wanted(); return n })
				on, id := a.client, ""
				busy.Set(true)
				problem.Set("")
				a.work(func(ctx context.Context) (err error) { id, err = on.AddSource(ctx, n); return err }, func(err error) {
					if client.SignedOut(err) {
						a.leave(sessionOver)
						return
					}
					if err == nil {
						a.notify("“" + n.Name + "” is added")
						done(client.Connection{ID: id, Name: n.Name, Kind: n.Kind, Way: n.Way, Address: n.Address, SSH: n.SSH.On})
					}
					c.Post(func() {
						busy.Set(false)
						if err == nil {
							open.Set(false)
						} else {
							problem.Set(err.Error())
						}
					})
				})
			})
		})
	})
}

// answered words how another platform answers. good is false when machines
// cannot be brought over from it like this.
func answered(v client.SourceState) (text, more string, good bool) {
	switch {
	case v.Status == "auth_error" && v.Warning != "" && v.Warning != "Invalid credentials":
		return "It refuses the user or the password.", v.Warning + ".", false
	case v.Status == "auth_error":
		return "It refuses the user or the password.", "Fill them in again under Change.", false
	case v.Status != "online":
		return "It does not answer as it should.", cmp.Or(v.Error, v.Warning, "Check the address and whether the server reaches it."), false
	}
	text = "It answers: " + cmp.Or(v.Version, "version not told")
	if name := cmp.Or(v.Name, v.Cluster); name != "" {
		text += ", " + name
	}
	if v.Hosts > 0 {
		text += ", " + many(v.Hosts, "host")
	}
	if v.Full != nil && !*v.Full && !v.VCenter {
		more = "It has the free license, which refuses changes from outside. Only machines that you turn off yourself can come over."
	}
	return text + ".", more, true
}

// trying is the dialog that shows whether another platform answers, also over
// SSH.
func (a *App) trying(opened *ui.Signal[client.Connection]) {
	ui.DialogFor(opened, func(v client.Connection, panel ui.Element) {
		panel.Label("Check").Style(s.Width(560), s.MaxWidth(560))
		state := just(a, 0, func(ctx context.Context, c *client.Client) (client.SourceState, error) { return c.SourceState(ctx, v) })
		ui.Text("Check of “" + v.Name + "”").Style(title)
		state.failed()
		ui.Show(func() bool { return state.problem.Get() == "" && !state.first.Get() }, func() {
			ui.Text(func() string { text, _, _ := answered(state.now()); return text }).Selectable()
			ui.Text(func() string { _, more, _ := answered(state.now()); return more }).Style(warning).Selectable()
		})
		again := state.again
		if v.SSH {
			heading("SSH")
			ssh := a.tryingSSH(v.ID)
			again = func() {
				state.again()
				ssh()
			}
		}
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Check again").OnClick(func() { again() })
			ui.PrimaryButton("Close").OnClick(func() { opened.Set(client.Connection{}) })
		})
	})
}

// tryingSSH shows how the sign-in over SSH goes, and lets the user trust the
// keys of hosts that are new. It returns what tries again.
func (a *App) tryingSSH(id string) (again func()) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.SSHTry, error) { return c.TrySSH(ctx, id, nil) })
	l.shows("There is no host to try.")
	ui.Dynamic(func() {
		for _, n := range l.list.Get() {
			if n.Status == "ok" {
				ui.Text(n.Node + " lets ProxCenter in.")
				continue
			}
			k := n.HostKey
			switch {
			case k == nil || k.Fingerprint == "":
				ui.Text(n.Node + ": " + cmp.Or(n.Error, "it does not let ProxCenter in")).Style(warning).Selectable()
			case k.State == "mismatch":
				ui.Text(n.Node + " shows another key than the one that is trusted. If nobody set it up anew, someone may stand in between.").Style(warning)
				ui.Text("The page Server shows both keys under SSH keys.").Style(muted)
			default:
				ui.Text(n.Node + " shows a key that nobody has trusted yet.").Style(warning)
				ui.Text("Trust it only if the host itself shows the same one: ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub").Style(muted)
				ui.Text(k.Fingerprint).Style(code).Selectable()
				ui.Row().Style(buttons).Children(func() {
					ui.Button("Trust this key").Label("Trust the key of " + n.Node).OnClick(func() {
						a.change("The key of "+n.Node+" is trusted", func(ctx context.Context, c *client.Client) error {
							return c.ConfirmHostKey(ctx, k.Endpoint, k.Fingerprint)
						}, l.again)
					})
				})
			}
		}
	})
	return l.again
}

// changing is the dialog that changes a connection.
func (a *App) changing(opened *ui.Signal[client.Connection], done func()) {
	ui.DialogFor(opened, func(v client.Connection, panel ui.Element) {
		panel.Label("Change the connection").Style(s.Width(520), s.MaxWidth(520))
		l := just(a, 0, func(ctx context.Context, c *client.Client) (client.Settings, error) { return c.Settings(ctx, v.ID) })
		settled(l, func(was client.Settings) { a.changeForm(was, func() { opened.Set(client.Connection{}) }, done) })
		ui.Show(func() bool { return len(l.list.Get()) == 0 }, func() {
			ui.Row().Style(buttons).Children(func() { ui.Button("Close").OnClick(func() { opened.Set(client.Connection{}) }) })
		})
	})
}

func (a *App) changeForm(was client.Settings, end, done func()) {
	other, ssh := was.Source(), newLogin(was)
	name, address, user, secret := ui.NewSignal(was.Name), ui.NewSignal(was.Address), ui.NewSignal(""), ui.NewSignal("")
	center, checks := ui.NewSignal(was.Datacenter), ui.NewSignal(!was.Insecure)
	busy, problem, asked := ui.NewSignal(false), ui.NewSignal(""), ui.NewSignal[*client.Unconfirmed](nil)
	hasSSH := was.Kind == "pve" || was.Kind == "pbs" || was.Way == "esxi"
	wanted := func() (n client.Changed, wrong string) {
		n = client.Changed{User: strings.TrimSpace(user.Get()), Secret: secret.Get()}
		if hasSSH {
			var v client.SSH
			if v, wrong = ssh.value(); v.On || was.SSH {
				n.SSH = &v
			}
		}
		at := secured(address.Get())
		if v := strings.TrimSpace(name.Get()); v != was.Name {
			n.Name = v
		}
		if at != was.Address {
			n.Address = at
		}
		if v := strings.TrimSpace(center.Get()); v != was.Datacenter {
			n.Datacenter = &v
		}
		if insecure := !checks.Get(); insecure != was.Insecure {
			n.Insecure = &insecure
		}
		switch {
		case strings.TrimSpace(name.Get()) == "" || at == "":
			wrong = "The name and the address cannot be empty."
		case other && n.Secret == "" && (n.Address != "" || n.Insecure != nil && *n.Insecure):
			wrong = "Type the password again, so that the stored one never goes to a server nobody checked."
		}
		return n, wrong
	}
	c := ui.Current()
	save := func(confirmed string) {
		n := ui.Untrack(func() client.Changed { n, _ := wanted(); return n })
		n.Confirmed = confirmed
		on := a.client
		busy.Set(true)
		problem.Set("")
		a.work(func(ctx context.Context) error { return on.ChangeConnection(ctx, was.Connection, n) }, func(err error) {
			if client.SignedOut(err) {
				a.leave(sessionOver)
				return
			}
			if err == nil {
				a.notify("“" + cmp.Or(n.Name, was.Name) + "” is changed")
				done()
			}
			c.Post(func() {
				busy.Set(false)
				var no *client.Unconfirmed
				switch {
				case err == nil:
					end()
				case errors.As(err, &no):
					asked.Set(no)
				default:
					asked.Set(nil)
					problem.Set(err.Error())
				}
			})
		})
	}
	ui.DynamicOn(asked.Get, func(no *client.Unconfirmed) {
		if no != nil {
			confirming(no, "Trust it and save", busy, func() { asked.Set(nil) }, func() { save(no.Fingerprint) })
			return
		}
		ui.Text("Change “" + was.Name + "”").Style(title)
		ui.Text(platform(was.Connection)).Style(muted)
		beside(func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) }, entry("Address", address))
		if other {
			beside(func() { ui.Field("User", func() { ui.TextInput(user).Placeholder("stays as it is") }) }, func() {
				ui.Field("Password", func() { ui.TextInput(secret).Password(true).Placeholder("stays as it is") })
			})
		} else {
			ui.Field("API token", func() { ui.TextInput(secret).Password(true).Placeholder("stays as it is") }).Description("Its id and secret, such as root@pam!proxcenter=0123-4567.")
		}
		if was.Way == "vcenter" {
			ui.Field("Datacenter", func() { ui.TextInput(center).Placeholder("found by itself") })
		}
		if was.Kind == client.HyperV {
			ui.Text("Its disks are on the share “" + cmp.Or(was.Share, "VMs") + "”. For another share, remove the connection and add it again.").Style(muted)
		}
		ui.Checkbox(checks, "Check its certificate")
		if hasSSH {
			why := whyESXi
			if !other {
				why = "SSH to the nodes, for what the API cannot do."
			}
			ssh.view(why)
		}
		ui.Text(func() string { _, wrong := wanted(); return wrong }).Style(muted)
		ui.Show(func() bool { return problem.Get() != "" }, func() { ui.Text(problem).Style(warning) })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(end)
			ui.PrimaryButton("Save").Disabled(func() bool { _, wrong := wanted(); return busy.Get() || wrong != "" }).OnClick(func() { save("") })
		})
	})
}
