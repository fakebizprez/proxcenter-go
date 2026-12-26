package app

import (
	"context"
	"errors"
	"slices"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// loaded is something a view reads from the server for itself.
type loaded[T any] struct {
	list    *ui.Signal[[]T]
	first   *ui.Signal[bool] // it has not been read yet
	problem *ui.Signal[string]
	// again reads it now.
	again func()
}

// load reads a list as the view opens, and then every so often if every is
// not 0. It ends with the view.
func load[T any](a *App, every time.Duration, read func(context.Context, *client.Client) ([]T, error)) *loaded[T] {
	l := &loaded[T]{list: ui.NewSignalFunc([]T(nil), nil), first: ui.NewSignal(true), problem: ui.NewSignal("")}
	ctx, stop := context.WithCancel(context.Background())
	c, on := ui.Current(), a.client
	reading, wanted := false, false
	cancel := func() {}
	ui.OnCleanup(func() { stop(); cancel() })
	l.again = func() {
		if wanted = reading; reading || ctx.Err() != nil {
			return
		}
		reading = true
		cancel()
		var got []T
		a.work(func(context.Context) (err error) { got, err = read(ctx, on); return err }, func(err error) {
			reading = false
			switch {
			case ctx.Err() != nil:
				return
			case client.SignedOut(err):
				a.leave(sessionOver)
				return
			case err != nil:
				l.problem.Set(err.Error())
			default:
				l.problem.Set("")
				l.list.Set(got)
			}
			l.first.Set(false)
			if wanted {
				l.again()
			} else if every > 0 {
				cancel = c.After(every, l.again)
			}
		})
	}
	l.again()
	return l
}

// shows says that the list is not there yet, why it is not, or that it is
// empty.
func (l *loaded[T]) shows(empty string) {
	ui.Show(func() bool { return l.problem.Get() != "" }, func() { ui.Text(l.problem).Style(warning, s.Padding(8, 12)) })
	ui.Show(func() bool { return l.problem.Get() == "" && len(l.list.Get()) == 0 }, func() {
		ui.Text(func() string {
			if l.first.Get() {
				return "Reading…"
			}
			return empty
		}).Style(muted, s.Padding(8, 12))
	})
}

// asker remembers who asks the server for something. The answer can come when
// somebody else is here, and may not show to them.
type asker struct {
	user string
	live context.Context
}

func (a *App) asking() asker { return asker{a.user.Peek().ID, a.live} }

// theirs reports whether the one who asked is still here, also in another tenant.
func (a *App) theirs(q asker) bool { return a.user.Peek().ID == q.user }

// here reports whether nothing has changed since: neither who is here, nor their
// tenant, nor their session.
func (a *App) here(q asker) bool { return a.theirs(q) && a.live == q.live }

// change asks the server for something and says how it went.
func (a *App) change(done string, f func(context.Context, *client.Client) error, after func()) {
	c, q := a.client, a.asking()
	a.work(func(ctx context.Context) error { return f(ctx, c) }, func(err error) {
		unsure := errors.As(err, new(*client.Unsure))
		if unsure { // also to who just left, because somebody has to look
			a.warn(err.Error())
		}
		if !a.theirs(q) || client.SignedOut(err) && !a.here(q) {
			return
		}
		blocked := client.BlockedBy(err)
		switch {
		case client.SignedOut(err):
			a.leave(sessionOver)
			return
		case errors.Is(err, client.ErrNotApplied):
			a.warn(done + ", but a cluster does not use it yet, because somebody else is changing its network. It does once that is applied on the page “Networks”.")
		case blocked != nil && a.here(q):
			a.blocked.Set(blocked)
			if !blocked.Made() {
				return
			}
		case unsure: // what may be there must show
		case err != nil:
			a.notify(err.Error())
			return
		default:
			a.notify(done)
		}
		if after != nil {
			after()
		}
	})
}

// once is for one thing to make. A dialog takes one as it opens, so that it makes
// the thing once, whatever happens to the answers and however often somebody
// clicks.
func (a *App) once() *client.Once {
	return a.client.Once(func(what string) {
		a.post(func() {
			a.notify("No answer yet about " + what + ". The server is asked again, which can take some minutes.")
		})
	})
}

// question asks before something that cannot be undone.
type question struct {
	open          *ui.Signal[bool]
	title, detail *ui.Signal[string]
	do            func()
}

// questions adds the dialog of a view.
func questions() *question {
	q := &question{open: ui.NewSignal(false), title: ui.NewSignal(""), detail: ui.NewSignal("")}
	ui.AlertDialog(q.open, q.title, q.detail, ui.AlertButton{Label: "Cancel"}, ui.AlertButton{Label: "Go on", Destructive: true, OnClick: func() { q.do() }})
	return q
}

func (q *question) ask(title, detail string, do func()) {
	q.do = do
	q.title.Set(title)
	q.detail.Set(detail)
	q.open.Set(true)
}

// when writes a time of Proxmox in the zone of the user.
func when(seconds int64) string {
	if seconds <= 0 {
		return "–"
	}
	return time.Unix(seconds, 0).Format("2006-01-02 15:04")
}

// pick returns the row with a key, or nil.
func pick[T any, K comparable](rows []T, key func(T) K, chosen K) *T {
	if i := slices.IndexFunc(rows, func(r T) bool { return key(r) == chosen }); i >= 0 {
		return &rows[i]
	}
	return nil
}
