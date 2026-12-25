package app

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// notices shows the messages for the user above every page.
func (a *App) notices() {
	l := load(a, 5*time.Minute, func(ctx context.Context, c *client.Client) ([]client.Notice, error) { return c.Notices(ctx) })
	a.renotice = l.again
	// A message that has changed shows again.
	id := func(v client.Notice) string { return v.ID + "@" + v.Changed.UTC().Format(time.RFC3339Nano) }
	closed := ui.NewSignalFunc(a.kept.Closed, slices.Equal[[]string])
	shown := func() []client.Notice {
		return slices.DeleteFunc(slices.Clone(l.list.Get()), func(v client.Notice) bool { return v.Closable && slices.Contains(closed.Get(), id(v)) })
	}
	ui.For(shown, id, func(v client.Notice) {
		color := s.Hex(v.Color)
		ui.Row().Style(bar, s.Background(s.Hex(v.Background))).Role(ui.RoleStatus).Children(func() {
			ui.Text(v.Text).Style(s.TextColor(color), push, s.Basis(0))
			if v.Closable {
				ui.Button("Close").Label("Close this message").OnClick(func() {
					// What nobody shows any more need not be remembered.
					next := slices.DeleteFunc(slices.Clone(closed.Peek()), func(k string) bool {
						return !slices.ContainsFunc(l.list.Peek(), func(v client.Notice) bool { return id(v) == k })
					})
					next = append(next, id(v))
					closed.Set(next)
					a.kept.Closed = next
					a.save(a.client.Cookies())
				})
			}
		})
	})
}

// looks are the colors a message can have.
var looks = []struct{ name, back, text string }{
	{"Information", "#1d4ed8", "#ffffff"}, {"Good news", "#15803d", "#ffffff"}, {"Warning", "#92400e", "#ffffff"}, {"Trouble", "#b91c1c", "#ffffff"},
}

func lookOf(p client.Post) string {
	for _, l := range looks {
		if strings.EqualFold(l.back, p.Background) && strings.EqualFold(l.text, p.Color) {
			return l.name
		}
	}
	return ""
}

var postFor = []client.Named{{ID: "all", Name: "Everyone"}, {ID: "tenants", Name: "People of some tenants"}, {ID: "roles", Name: "People with some roles"}}

// posts is the page where administrators write to all users.
func (a *App) posts() {
	a.guarded("Notices", true, []string{"admin.settings"}, func(client.Held) {
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Post, error) { return c.Posts(ctx) })
		changed := func() { l.again(); a.renotice() }
		id := func(p client.Post) string { return p.ID }
		chosen, editing, q := ui.NewSignal(""), ui.NewSignal[*client.Post](nil), questions()
		current := ui.NewMemoFunc(func() *client.Post { return pick(l.list.Get(), id, chosen.Get()) }, nil)
		none := func() bool { return current.Get() == nil }
		ui.Row().Style(bar).Children(func() {
			ui.Text("Notices to users").Style(title)
			ui.Text("They stand above every page.").Style(muted, push)
			ui.Button("Refresh").OnClick(l.again)
		})
		ui.Row().Style(bar).Children(func() {
			ui.Button("Write a message").OnClick(func() {
				editing.Set(&client.Post{Background: looks[0].back, Color: looks[0].text, Closable: true, On: true, For: "all"})
			})
			ui.Button("Change").Disabled(none).OnClick(func() { editing.Set(current.Peek()) })
			ui.Button("Delete").Disabled(none).OnClick(func() {
				p := *current.Peek()
				q.ask("Delete this message?", "Nobody sees it any more: “"+p.Text+"”", func() {
					a.change("The message is deleted", func(ctx context.Context, c *client.Client) error { return c.DeletePost(ctx, p.ID) }, changed)
				})
			})
		})
		l.shows("No messages.")
		ui.Table(l.list, id, []ui.TableColumn{{Title: "Message", MinWidth: 280}, {Title: "Look", Width: 100}, {Title: "For", Width: 170}, {Title: "Shows", Width: 80}, {Title: "From", Width: 140}, {Title: "Until", Width: 140}}, func(p client.Post, col int) {
			who := postFor[0].Name
			if k := pick(postFor, func(n client.Named) string { return n.ID }, p.For); k != nil {
				who = k.Name
			}
			ui.Text([...]string{p.Text, cmp.Or(lookOf(p), "own colors"), who, yesNo[p.On && showsAt(p, time.Now())], at(p.From), at(p.Until)}[col]).Style(single)
		}).Select(chosen).RowLabel(func(p client.Post) string { return p.Text }).Label("Notices").Style(s.Grow(1))
		ui.DialogFor(editing, func(p *client.Post, panel ui.Element) { a.message(*p, panel, func() { editing.Set(nil) }, changed) })
	})
}

// showsAt reports whether a message shows at a time.
func showsAt(p client.Post, t time.Time) bool {
	return (p.From == nil || !p.From.After(t)) && (p.Until == nil || !p.Until.Before(t))
}

func (a *App) message(p client.Post, panel ui.Element, shut, done func()) {
	panel.Label("Message").Style(s.Width(520), s.MaxWidth(520))
	text, look, who := ui.NewSignal(p.Text), ui.NewSignal(lookOf(p)), ui.NewSignal(p.For)
	closable, on, targets := ui.NewSignal(p.Closable), ui.NewSignal(p.On), ui.NewSignalFunc(p.Targets, slices.Equal[[]string])
	from, until := instantOr(p.From, time.Now()), instantOr(p.Until, time.Now().Add(24*time.Hour))
	what := "Change the message"
	if p.ID == "" {
		what = "Write a message"
	}
	ui.Text(what).Style(title)
	ui.Field("Message", func() { ui.TextArea(text).Style(wide, s.Height(80)).Focus() })
	beside(choice("Look", look, func() (out []client.Named) {
		for _, l := range looks {
			out = append(out, client.Named{ID: l.name, Name: l.name})
		}
		if lookOf(p) == "" { // it was made with other colors, which stay
			out = append(out, client.Named{ID: "", Name: "Its own colors"})
		}
		return out
	}), choice("For", who, func() []client.Named { return postFor }))
	was := p.For
	ui.DynamicOn(who.Get, func(kind string) {
		if kind != was {
			targets.Set(nil)
			was = kind
		}
		if kind == "all" {
			return
		}
		ui.ScrollView().Style(s.Height(130), wide).Children(func() {
			if kind == "tenants" {
				ticked(targets, client.Provider, "The provider")
				a.customers(targets, func(client.Tenant) bool { return true })
				return
			}
			roles := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Role, error) { return c.Roles(ctx) })
			roles.shows("No roles.")
			ui.For(roles.list, func(r client.Role) string { return r.ID }, func(r client.Role) { ticked(targets, r.ID, r.Name) })
		})
	})
	beside(from.field("From"), until.field("Until"))
	ui.Checkbox(closable, "Readers can close it")
	ui.Checkbox(on, "It is on")
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(shut)
		ui.PrimaryButton("Save").Disabled(func() bool {
			return strings.TrimSpace(text.Get()) == "" || who.Get() != "all" && len(targets.Get()) == 0
		}).OnClick(func() {
			next := p
			next.Text, next.For, next.Targets, next.Closable, next.On, next.From, next.Until = strings.TrimSpace(text.Peek()), who.Peek(), targets.Peek(), closable.Peek(), on.Peek(), from.at(), until.at()
			for _, l := range looks {
				if l.name == look.Peek() {
					next.Background, next.Color = l.back, l.text
				}
			}
			a.change("The message is saved", func(ctx context.Context, c *client.Client) error { return c.SavePost(ctx, next) }, func() { shut(); done() })
		})
	})
}

// instant is a time the user may give, or leave open.
type instant struct {
	set  *ui.Signal[bool]
	time *ui.Signal[time.Time]
}

func instantOr(t *time.Time, usual time.Time) instant {
	if t != nil {
		return instant{ui.NewSignal(true), ui.NewSignal(t.Local())}
	}
	return instant{ui.NewSignal(false), ui.NewSignal(usual.Truncate(time.Hour).Local())}
}

func (m instant) at() *time.Time {
	if !m.set.Peek() {
		return nil
	}
	return new(m.time.Peek())
}

func (m instant) field(label string) func() {
	return func() {
		ui.Checkbox(m.set, label)
		ui.Show(m.set.Get, func() {
			ui.Row().Style(s.Gap(8)).Children(func() {
				ui.DateInput(m.time).Label(label + ", day")
				ui.TimeInput(m.time).Label(label + ", time")
			})
		})
	}
}
