package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var registryKinds = []struct{ id, name string }{{"generic", "Any registry"}, {"harbor", "Harbor"}, {"gitlab", "GitLab"}, {"ghcr", "GitHub"}, {"dockerhub", "Docker Hub"}}

func registryKind(id string) int {
	return max(0, slices.IndexFunc(registryKinds, func(k struct{ id, name string }) bool { return k.id == id }))
}

func registryState(r client.Registry) string {
	switch {
	case r.OK == nil:
		return "Not tried"
	case *r.OK:
		return "Works"
	}
	return cmp.Or(r.Problem, "Does not work")
}

// imageRegistries is the page with the places images come from.
func (a *App) imageRegistries() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Registry, error) { return c.Registries(ctx) })
	id := func(r client.Registry) string { return r.ID }
	q := questions()
	chosen, editing := ui.NewSignal(""), ui.NewSignal[*client.Registry](nil)
	images, logins := ui.NewSignal[*client.Registry](nil), ui.NewSignal[*client.Registry](nil)
	current := ui.NewMemoFunc(func() *client.Registry { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	button := func(label string, do func(client.Registry)) {
		ui.Button(label).Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			if r := current.Peek(); r != nil {
				do(*r)
			}
		})
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text("Image registries").Style(title)
		ui.Box().Style(push)
		ui.Button("Add a registry").OnClick(func() { editing.Set(&client.Registry{Kind: "generic"}) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		button("Change", func(r client.Registry) { editing.Set(&r) })
		button("Try again", func(r client.Registry) {
			a.tryStore(func(ctx context.Context, c *client.Client) (client.Registry, error) {
				return c.CheckRegistry(ctx, r.ID)
			}, l.again)
		})
		button("Its images", func(r client.Registry) { images.Set(&r) })
		button("Logins in clusters", func(r client.Registry) { logins.Set(&r) })
		button("Delete the registry", func(r client.Registry) {
			q.ask("Delete the registry “"+r.Name+"”?", "ProxCenter forgets it and its password. The images stay. So do the logins it wrote into clusters: take those out first if nobody needs them.", func() {
				a.change("“"+r.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteRegistry(ctx, r.ID) }, l.again)
			})
		})
	})
	l.shows("No registries. Clusters get their images from them.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 130}, {Title: "Kind", Width: 110}, {Title: "Address", MinWidth: 200}, {Title: "Signs in as", MinWidth: 120}, {Title: "State", MinWidth: 190}, {Title: "Tried", Width: 140}}, func(r client.Registry, col int) {
		where := r.Host
		if r.Namespace != "" {
			where += "/" + r.Namespace
		}
		t := ui.Text([...]string{r.Name, registryKinds[registryKind(r.Kind)].name, where, cmp.Or(r.User, "nobody"), registryState(r), at(r.Checked)}[col]).Style(single)
		if col == 4 && r.OK != nil && !*r.OK {
			t.Style(warning).Tooltip(r.Problem)
		}
	}).Select(chosen).OnActivate(func(r client.Registry) { editing.Set(&r) }).RowLabel(func(r client.Registry) string { return r.Name }).Label("Image registries").Style(s.Grow(1))
	a.registry(editing, l.again)
	ui.DialogFor(images, func(r *client.Registry, panel ui.Element) { a.registryImages(panel, r, func() { images.Set(nil) }) })
	ui.DialogFor(logins, func(r *client.Registry, panel ui.Element) { a.logins(panel, r, func() { logins.Set(nil) }) })
}

// tryStore saves or tries a registry and says what came of it.
func (a *App) tryStore(f func(context.Context, *client.Client) (client.Registry, error), after func()) {
	c := a.client
	var r client.Registry
	a.work(func(ctx context.Context) (err error) { r, err = f(ctx, c); return err }, func(err error) {
		switch {
		case client.SignedOut(err):
			a.leave(sessionOver)
			return
		case err != nil:
			a.notify(err.Error())
			return
		case r.OK != nil && *r.OK:
			a.notify("“" + r.Name + "” works")
		default:
			a.notify("“" + r.Name + "” is saved, but does not work. " + r.Problem)
		}
		after()
	})
}

func (a *App) registry(opened *ui.Signal[*client.Registry], done func()) {
	ui.DialogFor(opened, func(r *client.Registry, panel ui.Element) {
		panel.Label("Registry").Style(s.Width(480))
		var kinds []string
		for _, k := range registryKinds {
			kinds = append(kinds, k.name)
		}
		name, kind, address, host := ui.NewSignal(r.Name), ui.NewSignal(kinds[registryKind(r.Kind)]), ui.NewSignal(r.Address), ui.NewSignal(r.Host)
		group, user, secret, ca, insecure := ui.NewSignal(r.Namespace), ui.NewSignal(r.User), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(r.Insecure)
		is := func(name string) string { return registryKinds[slices.Index(kinds, name)].id }
		heading, keep := "Add a registry", ""
		if r.ID != "" {
			heading = "Change “" + r.Name + "”"
		}
		if r.HasSecret {
			keep = "Leave it empty to keep the one that is set. It is asked again when the address changes."
		}
		ui.Text(heading).Style(title)
		ui.Field("Name", func() { ui.TextInput(name).Focus() })
		ui.Field("Kind", func() { ui.Select(kind, kinds).Style(s.Width(s.Fill)) })
		ui.DynamicOn(kind.Get, func(name string) {
			k := is(name)
			hosted := k == "ghcr" || k == "dockerhub"
			if !hosted {
				ui.Field("Address", func() { ui.TextInput(address).Placeholder("https://registry.example.com") })
			}
			if k == "gitlab" {
				ui.Field("Address for images", func() { ui.TextInput(host).Placeholder("registry.gitlab.com") }).Description("What the names of the images start with.")
			}
			if hosted || k == "gitlab" {
				ui.Field(map[string]string{"ghcr": "Organization or user", "dockerhub": "Organization or user", "gitlab": "Group or project"}[k], func() { ui.TextInput(group) })
			}
			ui.Field("User name", func() { ui.TextInput(user) })
			f := ui.Field("Password or token", func() { ui.TextInput(secret).Password(true).Placeholder("") })
			if keep != "" {
				f.Description(keep)
			}
			if !hosted {
				f := ui.Field("Its certificate authority", func() {
					ui.TextArea(ca).Placeholder("-----BEGIN CERTIFICATE-----").Style(mono, s.Height(60), s.Width(s.Fill))
				})
				if r.HasCA {
					f.Description("One is set. Leave this empty to keep it.")
				}
				ui.Checkbox(insecure, "Do not check its certificate")
				ui.Show(insecure.Get, func() { ui.Text("Someone in between can then read the password.").Style(warning) })
			}
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return strings.TrimSpace(name.Get()) == "" }).OnClick(func() {
				next := *r
				next.Name, next.Kind, next.Address, next.Host, next.Namespace, next.User, next.Insecure = strings.TrimSpace(name.Peek()), is(kind.Peek()), strings.TrimSpace(address.Peek()), strings.TrimSpace(host.Peek()), strings.TrimSpace(group.Peek()), strings.TrimSpace(user.Peek()), insecure.Peek()
				password, authority := secret.Peek(), ca.Peek()
				opened.Set(nil)
				a.tryStore(func(ctx context.Context, c *client.Client) (client.Registry, error) {
					return c.SaveRegistry(ctx, next, password, authority)
				}, done)
			})
		})
	})
}

// registryImages shows the images of a registry, with their versions.
func (a *App) registryImages(panel ui.Element, r *client.Registry, shut func()) {
	panel.Label("Images of a registry").Style(s.Width(640), s.MaxWidth(640))
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.RegistryImage, error) {
		return c.RegistryImages(ctx, r.ID)
	})
	ref := func(i client.RegistryImage) string { return i.Ref }
	search, chosen := ui.NewSignal(""), ui.NewSignal("")
	shown := ui.NewMemoFunc(func() []client.RegistryImage {
		return slices.DeleteFunc(slices.Clone(l.list.Get()), func(i client.RegistryImage) bool { return !has(search.Get(), i.Name) })
	}, nil)
	ui.Row().Style(s.Width(s.Fill), s.Align(s.Center)).Children(func() {
		ui.Text("Images of “"+r.Name+"”").Style(title, push)
		ui.SearchField(search).Label("Search these images").Style(s.Width(200))
	})
	l.shows("It shows no images.")
	ui.Table(shown, ref, []ui.TableColumn{{Title: "Image", MinWidth: 300}}, func(i client.RegistryImage, _ int) { ui.Text(i.Name).Style(single) }).
		Select(chosen).RowLabel(func(i client.RegistryImage) string { return i.Name }).Label("Images").Style(s.Width(s.Fill), s.Height(260))
	ui.DynamicOn(chosen.Get, func(at string) {
		i := pick(l.list.Peek(), ref, at)
		if i == nil {
			ui.Text("Choose one to see its versions.").Style(muted)
			return
		}
		versions := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.RegistryImage, error) {
			return c.ImageVersions(ctx, r.ID, *i)
		})
		versions.shows("It has no versions.")
		ui.Text(func() string {
			var out []string
			for _, v := range versions.list.Get() {
				out = append(out, v.Name)
			}
			if n := len(out); n > 40 {
				out = append(out[:40], fmt.Sprintf("and %d more", n-40))
			}
			if len(out) == 0 {
				return ""
			}
			return "Versions: " + strings.Join(out, ", ")
		})
	})
	ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(shut) })
}

// logins shows in which namespaces the login of a registry is.
func (a *App) logins(panel ui.Element, r *client.Registry, shut func()) {
	panel.Label("Logins in clusters").Style(s.Width(620), s.MaxWidth(620))
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.PullSecret, error) {
		return c.PullSecrets(ctx, r.ID)
	})
	q := questions()
	ui.Text("Logins of “" + r.Name + "” in clusters").Style(title)
	ui.Text("The nodes of a cluster need the login in each namespace whose pods use private images.").Style(muted)
	l.shows("It is in no namespace yet.")
	ui.DynamicOn(func() string { return fmt.Sprint(l.list.Get()) }, func(string) {
		for _, v := range l.list.Peek() {
			ui.Row().Style(s.Width(s.Fill), s.Gap(12), s.Align(s.Center)).Children(func() {
				ui.Text(v.ClusterName+" / "+v.Namespace+" / "+v.Name).Style(push, single)
				if !v.Current {
					ui.Text("has an old password").Style(warning)
				}
				ui.Button("Take out").Label("Take out " + v.Namespace + "/" + v.Name).OnClick(func() {
					q.ask("Take the login out of “"+v.Namespace+"”?", "New pods there can no longer get private images of this registry. Those that run go on.", func() {
						a.change("The login is taken out", func(ctx context.Context, c *client.Client) error { return c.DeletePull(ctx, v) }, l.again)
					})
				})
			})
		}
	})
	if r.User == "" || !r.HasSecret {
		ui.Text("This registry has no user name and password to write.").Style(warning)
		ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(shut) })
		return
	}
	clusters := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Kube, error) { return c.Kubes(ctx) })
	cluster, namespace, name, every := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("registry-login"), ui.NewSignal(true)
	ids := func() (out []string) {
		for _, k := range clusters.list.Get() {
			out = append(out, k.ID)
		}
		return out
	}
	ui.Text("Write it into a namespace").Style(section)
	ui.Field("Cluster", func() {
		oneOf(cluster, ids, func(id string) string {
			if k := pick(clusters.list.Get(), func(k client.Kube) string { return k.ID }, id); k != nil {
				return k.Name
			}
			return ""
		})
	})
	ui.DynamicOn(cluster.Get, func(id string) {
		namespace.Set("")
		if id == "" {
			return
		}
		names := load(a, 0, func(ctx context.Context, c *client.Client) ([]string, error) { return c.Namespaces(ctx, id) })
		names.failed()
		ui.Field("Namespace", func() {
			oneOf(namespace, names.list.Get, itself)
		})
	})
	ui.Field("Name of the secret", func() { ui.TextInput(name) }).Description("What has this name already and is not from ProxCenter stays as it is.")
	ui.Checkbox(every, "All pods of the namespace use it, unless they name another account")
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Close").OnClick(shut)
		ui.PrimaryButton("Write it").Disabled(func() bool { return namespace.Get() == "" || strings.TrimSpace(name.Get()) == "" }).OnClick(func() {
			one, account := client.PullSecret{Cluster: cluster.Peek(), Namespace: namespace.Peek(), Name: strings.TrimSpace(name.Peek())}, ""
			if every.Peek() {
				account = "default"
			}
			a.change("The login is in “"+one.Namespace+"”", func(ctx context.Context, c *client.Client) error { return c.SharePull(ctx, r.ID, one, account) }, l.again)
		})
	})
}

// backupTargets is the page with the buckets for backups of clusters.
func (a *App) backupTargets() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.BackupTarget, error) {
		return c.BackupTargets(ctx)
	})
	id := func(t client.BackupTarget) string { return t.ID }
	q := questions()
	chosen, editing := ui.NewSignal(""), ui.NewSignal[*client.BackupTarget](nil)
	current := ui.NewMemoFunc(func() *client.BackupTarget { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Text("Backup targets").Style(title)
		ui.Box().Style(push)
		ui.Button("Add a target").OnClick(func() { editing.Set(&client.BackupTarget{}) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Change").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			if t := current.Peek(); t != nil {
				one := *t
				editing.Set(&one)
			}
		})
		ui.Button("Delete the target").Disabled(func() bool { t := current.Get(); return t == nil || len(t.Clusters) > 0 }).OnClick(func() {
			if t := current.Peek(); t != nil {
				one := *t
				q.ask("Delete the target “"+one.Name+"”?", "ProxCenter forgets the bucket and its key. The backups in it stay, but ProxCenter can no longer find them.", func() {
					a.change("“"+one.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteTarget(ctx, one.ID) }, l.again)
				})
			}
		})
	})
	l.shows("No targets. They are S3 buckets in which clusters keep their backups.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 130}, {Title: "Address", MinWidth: 200}, {Title: "Bucket", MinWidth: 130}, {Title: "Folder", MinWidth: 110}, {Title: "Used by", MinWidth: 150}}, func(t client.BackupTarget, col int) {
		ui.Text([...]string{t.Name, t.Endpoint, t.Bucket, cmp.Or(t.Folder, "–"), cmp.Or(strings.Join(t.Clusters, ", "), "no cluster")}[col]).Style(single)
	}).Select(chosen).OnActivate(func(t client.BackupTarget) { editing.Set(&t) }).RowLabel(func(t client.BackupTarget) string { return t.Name }).Label("Backup targets").Style(s.Grow(1))
	a.target(editing, l.again)
}

func (a *App) target(opened *ui.Signal[*client.BackupTarget], done func()) {
	ui.DialogFor(opened, func(t *client.BackupTarget, panel ui.Element) {
		panel.Label("Backup target").Style(s.Width(480))
		name, address, bucket, region, folder, key, secret := ui.NewSignal(t.Name), ui.NewSignal(t.Endpoint), ui.NewSignal(t.Bucket), ui.NewSignal(t.Region), ui.NewSignal(t.Folder), ui.NewSignal(t.Key), ui.NewSignal("")
		plain, unchecked, said, good := ui.NewSignal(t.Insecure), ui.NewSignal(t.SkipVerify), ui.NewSignal(""), ui.NewSignal(false)
		what := func() client.BackupTarget {
			out := *t
			for _, f := range []struct {
				to   *string
				from *ui.Signal[string]
			}{{&out.Name, name}, {&out.Endpoint, address}, {&out.Bucket, bucket}, {&out.Region, region}, {&out.Folder, folder}, {&out.Key, key}} {
				*f.to = strings.TrimSpace(f.from.Peek())
			}
			out.Insecure, out.SkipVerify = plain.Peek(), unchecked.Peek()
			return out
		}
		empty := func() bool {
			return name.Get() == "" || address.Get() == "" || bucket.Get() == "" || key.Get() == "" || t.ID == "" && secret.Get() == ""
		}
		heading := "Add a target"
		if t.ID != "" {
			heading = "Change “" + t.Name + "”"
		}
		ui.Text(heading).Style(title)
		ui.Field("Name", func() { ui.TextInput(name).Focus() })
		ui.Field("Address", func() { ui.TextInput(address).Placeholder("s3.example.com:9000") }).Description("Without https in front.")
		ui.Row().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
			for _, f := range []struct {
				label, hint string
				value       *ui.Signal[string]
			}{{"Bucket", "", bucket}, {"Folder", "none", folder}, {"Region", "any", region}} {
				ui.Column().Style(s.Grow(1), s.Basis(0), s.Align(s.Stretch)).Children(func() {
					ui.Field(f.label, func() { ui.TextInput(f.value).Placeholder(f.hint).Style(s.Width(s.Fill)) })
				})
			}
		})
		ui.Field("Access key", func() { ui.TextInput(key) })
		f := ui.Field("Secret key", func() { ui.TextInput(secret).Password(true).Placeholder("") })
		if t.ID != "" {
			f.Description("Leave it empty to keep the one that is set. It is asked again when the address changes.")
		}
		ui.Checkbox(plain, "Without encryption")
		ui.Checkbox(unchecked, "Do not check its certificate")
		ui.Show(func() bool { return plain.Get() || unchecked.Get() }, func() { ui.Text("Someone in between can then read the backups and the keys.").Style(warning) })
		ui.DynamicOn(func() [2]string { return [2]string{said.Get(), fmt.Sprint(good.Get())} }, func(v [2]string) {
			if v[0] != "" {
				text := ui.Text(v[0])
				if v[1] != "true" {
					text.Style(warning)
				}
			}
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.Button("Try it").Disabled(empty).OnClick(func() {
				c, one, hidden := a.client, what(), secret.Peek()
				a.work(func(ctx context.Context) error { return c.TryTarget(ctx, one, hidden) }, func(err error) {
					if client.SignedOut(err) {
						a.leave(sessionOver)
						return
					}
					good.Set(err == nil)
					said.Set("The bucket can be used.")
					if err != nil {
						said.Set(err.Error())
					}
				})
			})
			ui.PrimaryButton("Save").Disabled(empty).OnClick(func() {
				one, hidden := what(), secret.Peek()
				opened.Set(nil)
				a.change("“"+one.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveTarget(ctx, one, hidden) }, done)
			})
		})
	})
}

// oneOf is a list to choose from in which nothing is chosen yet.
func oneOf(value *ui.Signal[string], options func() []string, name func(string) string) {
	ui.SelectNamed(value, func() []string { return append([]string{""}, options()...) }, func(v string) string {
		if v == "" {
			return "Choose one"
		}
		return name(v)
	}).Style(s.Width(s.Fill))
}

func itself(v string) string { return v }
