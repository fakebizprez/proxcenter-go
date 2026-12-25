package app

import (
	"cmp"
	"context"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// changeKinds are what the log watches, and what each is called.
var changeKinds = []client.Named{{ID: "guest", Name: "Guest"}, {ID: "storage", Name: "Storage"}, {ID: "pool", Name: "Pool"}, {ID: "backup", Name: "Backup job"}, {ID: "ha", Name: "High availability"}, {ID: "network", Name: "Network of a node"}, {ID: "dns", Name: "Name servers of a node"},
	{ID: "options", Name: "Options"}, {ID: "firewall-options", Name: "Firewall options"}, {ID: "firewall-rule", Name: "Firewall rule"}, {ID: "firewall-group", Name: "Security group"}, {ID: "firewall-set", Name: "Address set"}, {ID: "firewall-alias", Name: "Address name"},
	{ID: "user", Name: "User"}, {ID: "group", Name: "Group"}, {ID: "role", Name: "Role"}, {ID: "permission", Name: "Permission"}}

func kindName(id string) string {
	if k := pick(changeKinds, func(n client.Named) string { return n.ID }, id); k != nil {
		return k.Name
	}
	return id
}

// subject names what was changed.
func subject(c client.ConfigChange) string {
	switch {
	case c.Kind == "guest":
		return cmp.Or(c.Name, "?") + " (" + c.Object + ")"
	case c.Kind == "network":
		return c.Name + " on " + c.Node
	}
	return cmp.Or(c.Name, c.Object)
}

// inShort says what is different in one line.
func inShort(c client.ConfigChange) string {
	if c.Action != "changed" {
		return map[string]string{"added": "New", "removed": "Deleted"}[c.Action]
	}
	var out []string
	for _, f := range c.Fields {
		text := f.Key
		switch {
		case f.Hidden || len(f.Before)+len(f.After) > 60 || strings.Contains(f.Before+f.After, "\n"):
			text += " changed"
		case f.Before == "":
			text += " set to " + f.After
		case f.After == "":
			text += " taken away, was " + f.Before
		default:
			text += " from " + f.Before + " to " + f.After
		}
		out = append(out, text)
	}
	return strings.Join(out, ", ")
}

func (a *App) changeLog() {
	a.guarded("Changes", false, []string{"connection.view"}, func(client.Held) {
		cluster, kind, search, opened := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal[*client.ConfigChange](nil)
		every := func(name string, all func() []client.Named) func() []client.Named {
			return func() []client.Named { return append([]client.Named{{Name: name}}, all()...) }
		}
		ui.Row().Style(bar).Children(func() {
			ui.Text("Changes").Style(title, push)
			narrow := func(label string, sig *ui.Signal[string], all func() []client.Named, width float32) {
				ui.SelectNamed(sig, func() (ids []string) {
					for _, n := range all() {
						ids = append(ids, n.ID)
					}
					return ids
				}, func(id string) string {
					if n := pick(all(), func(n client.Named) string { return n.ID }, id); n != nil {
						return n.Name
					}
					return id
				}).Label(label).Style(s.Width(width))
			}
			narrow("Show cluster", cluster, every("Every cluster", a.clusters), 150)
			narrow("Show kind", kind, every("Everything", func() []client.Named { return changeKinds }), 190)
			ui.SearchField(search).Label("Search changes").Style(s.Width(200))
		})
		ui.DynamicOn(func() [2]string { return [2]string{cluster.Get(), kind.Get()} }, func(which [2]string) {
			// Older lines are added below what the first page shows.
			older, more, busy := ui.NewSignalFunc([]client.ConfigChange(nil), nil), ui.NewSignal(false), ui.NewSignal(false)
			l := load(a, time.Minute, func(ctx context.Context, c *client.Client) ([]client.ConfigChange, error) {
				all, further, err := c.ChangeLog(ctx, which[0], which[1], 0)
				a.post(func() {
					if len(older.Peek()) == 0 {
						more.Set(further)
					}
				})
				return all, err
			})
			shown := ui.NewMemoFunc(func() (out []client.ConfigChange) {
				last := int64(0)
				for _, c := range append(append([]client.ConfigChange{}, l.list.Get()...), older.Get()...) {
					if last != 0 && c.ID >= last {
						continue // a new page has pushed it down
					}
					last = c.ID
					if has(search.Get(), subject(c), kindName(c.Kind), c.Cluster, inShort(c), strings.Join(c.Who, " ")) {
						out = append(out, c)
					}
				}
				return out
			}, nil)
			l.shows("Nothing was changed. The first reading of a cluster only remembers how it is.")
			chosen := ui.NewSignal("")
			id := func(c client.ConfigChange) string { return itoa(int(c.ID)) }
			ui.Table(shown, id, []ui.TableColumn{{Title: "Found", Width: 130}, {Title: "Cluster", Width: 100}, {Title: "Kind", Width: 130}, {Title: "What", MinWidth: 150}, {Title: "Change", MinWidth: 250}, {Title: "Who worked on it", Width: 140}}, func(c client.ConfigChange, col int) {
				text := ui.Text([...]string{clock(c.At), c.Cluster, kindName(c.Kind), subject(c), inShort(c), strings.Join(c.Who, ", ")}[col]).Style(single)
				if col == 4 && c.Action == "removed" {
					text.Style(warning)
				}
			}).Select(chosen).OnActivate(func(c client.ConfigChange) { opened.Set(&c) }).RowLabel(func(c client.ConfigChange) string { return subject(c) + ": " + inShort(c) }).Label("Changes").Style(s.Grow(1))
			ui.Row().Style(bar).Children(func() {
				ui.Text("Each cluster is compared every ten minutes.").Style(muted, push)
				ui.Button("Older").Disabled(func() bool { return !more.Get() || busy.Get() }).OnClick(func() {
					all := append(append([]client.ConfigChange{}, l.list.Peek()...), older.Peek()...)
					if len(all) == 0 {
						return
					}
					before, c, found, further := all[len(all)-1].ID, a.client, []client.ConfigChange(nil), false
					busy.Set(true)
					a.work(func(ctx context.Context) (err error) {
						found, further, err = c.ChangeLog(ctx, which[0], which[1], before)
						return err
					}, func(err error) {
						busy.Set(false)
						switch {
						case client.SignedOut(err):
							a.leave(sessionOver)
						case err != nil:
							a.notify(err.Error())
						default:
							older.Set(append(append([]client.ConfigChange{}, older.Peek()...), found...))
							more.Set(further)
						}
					})
				})
				ui.Button("Details").Disabled(func() bool { return chosen.Get() == "" }).OnClick(func() { opened.Set(pick(shown.Peek(), id, chosen.Peek())) })
			})
		})
		changeDetails(opened)
	})
}

func changeDetails(opened *ui.Signal[*client.ConfigChange]) {
	ui.DialogFor(opened, func(c *client.ConfigChange, panel ui.Element) {
		panel.Label("Details of the change").Style(s.Width(560))
		ui.Text(subject(*c)).Style(title)
		text := kindName(c.Kind) + " in " + c.Cluster + ". Changed between " + clock(c.Since) + " and " + clock(c.At) + "."
		if len(c.Who) > 0 {
			text += " Tasks of these users ran on it at that time: " + strings.Join(c.Who, ", ") + "."
		}
		ui.Text(text).Style(muted)
		cell := func(text string, width float32) {
			ui.Text(cmp.Or(text, "–")).Style(mono, s.Width(width)).Selectable()
		}
		ui.ScrollView().Style(s.MaxHeight(420), wide).Children(func() {
			ui.Column().Style(s.Gap(6)).Children(func() {
				head := []string{"Value", "Before", "After"}
				ui.Row().Style(s.Gap(12)).Children(func() {
					for i, h := range head {
						ui.Text(h).Style(s.FontWeight(s.Bold), s.Width([]float32{110, 190, 190}[i]))
					}
				})
				for _, f := range c.Fields {
					ui.Row().Style(s.Gap(12)).Children(func() {
						ui.Text(f.Key).Style(s.Width(110))
						if f.Hidden {
							ui.Text("Not shown, because it may be a secret.").Style(muted)
							return
						}
						cell(f.Before, 190)
						cell(f.After, 190)
					})
				}
			})
		})
		ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(func() { opened.Set(nil) }) })
	})
}
