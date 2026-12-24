package app

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// kinds shows the roles there are.
func (a *App) kinds() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Role, error) { return c.Roles(ctx) })
	q := questions()
	chosen, editing := ui.NewSignal(""), ui.NewSignal[*client.Role](nil)
	id := func(r client.Role) string { return r.ID }
	current := ui.NewMemoFunc(func() *client.Role { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	fixed := func() bool { r := current.Get(); return r == nil || r.System }
	with := func(f func(client.Role)) func() {
		return func() {
			if r := current.Peek(); r != nil {
				f(*r)
			}
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text("Roles and their rights").Style(title)
		ui.Box().Style(push)
		ui.Button("New role").OnClick(func() { editing.Set(&client.Role{}) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Change").Disabled(fixed).OnClick(with(func(r client.Role) { editing.Set(&r) }))
		ui.Button("Copy").Disabled(func() bool { return current.Get() == nil }).OnClick(with(func(r client.Role) {
			editing.Set(&client.Role{Name: r.Name + " copy", Description: r.Description, Rights: r.Rights})
		}))
		ui.Button("Delete").Disabled(fixed).OnClick(with(func(r client.Role) {
			q.ask("Delete the role “"+r.Name+"”?", "It cannot be brought back.", func() {
				a.change("“"+r.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteRole(ctx, r.ID) }, l.again)
			})
		}))
		ui.Text(func() string {
			if r := current.Get(); r != nil && r.System {
				return "A built-in role cannot be changed. Copy it instead."
			}
			return ""
		}).Style(muted)
	})
	l.shows("No roles.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Role", MinWidth: 160}, {Title: "Kind", Width: 100}, {Title: "Rights", Width: 70, Align: s.End}, {Title: "Users", Width: 70, Align: s.End}, {Title: "Description", MinWidth: 300}}, func(r client.Role, col int) {
		kind := "own"
		switch {
		case r.System:
			kind = "built-in"
		case r.Audience != "":
			kind = "for tenants"
		}
		ui.Text([...]string{r.Name, kind, itoa(len(r.Rights)), itoa(r.Users), r.Description}[col]).Style(single)
	}).Select(chosen).RowLabel(func(r client.Role) string { return r.Name }).Label("Roles").Style(s.Grow(1))
	a.defining(editing, l.again)
}

// defining is the dialog that makes or changes a role. One without an id is new.
func (a *App) defining(opened *ui.Signal[*client.Role], done func()) {
	ui.DialogFor(opened, func(r *client.Role, panel ui.Element) {
		panel.Label("Role").Style(s.Width(620), s.MaxWidth(620))
		name, description, search := ui.NewSignal(r.Name), ui.NewSignal(r.Description), ui.NewSignal("")
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Right, error) { return c.Rights(ctx) })
		had := map[string]bool{}
		for _, v := range r.Rights {
			had[v.ID] = true
		}
		has := ui.NewSignalFunc(had, maps.Equal[map[string]bool])
		heading := "Change “" + r.Name + "”"
		if r.ID == "" {
			heading = "New role"
		}
		ui.Text(heading).Style(title)
		if r.Users > 0 {
			ui.Text(fmt.Sprintf("What you change holds at once for the %d who have it.", r.Users)).Style(muted)
		}
		beside(
			func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) },
			func() { ui.Field("Description", func() { ui.TextInput(description) }) },
		)
		ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
			ui.Text(func() string { return fmt.Sprintf("Rights chosen: %d", len(has.Get())) }).Style(push)
			ui.SearchField(search).Label("Search rights").Style(s.Width(240))
		})
		l.shows("No rights.")
		shown := func() []client.Right {
			words := strings.Fields(strings.ToLower(search.Get()))
			return slices.DeleteFunc(slices.Clone(l.list.Get()), func(v client.Right) bool {
				text := strings.ToLower(v.ID + " " + v.Description)
				return slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(text, w) })
			})
		}
		ui.List(shown, func(v client.Right) string { return v.ID }, func(v client.Right, _ ui.ListRow) {
			on := ui.NewSignal(has.Peek()[v.ID])
			ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Padding(4, 8)).Children(func() {
				ui.Checkbox(on, "").Label(v.ID).OnChange(func() {
					next := maps.Clone(has.Peek())
					if delete(next, v.ID); on.Peek() {
						next[v.ID] = true
					}
					has.Set(next)
				})
				ui.Text(v.Description).Style(single, push)
				if v.Dangerous {
					ui.Text("dangerous").Style(warning)
				}
				ui.Text(v.ID).Style(muted, single)
			})
		}).Label("Rights").Style(s.Height(300), s.Width(s.Fill))
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return strings.TrimSpace(name.Get()) == "" || len(l.list.Get()) == 0 }).OnClick(func() {
				id, name, description, rights := r.ID, strings.TrimSpace(name.Peek()), strings.TrimSpace(description.Peek()), slices.Sorted(maps.Keys(has.Peek()))
				opened.Set(nil)
				a.change("“"+name+"” is saved", func(ctx context.Context, c *client.Client) error {
					return c.SaveRole(ctx, id, name, description, rights)
				}, done)
			})
		})
	})
}
