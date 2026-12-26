package portal

import (
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

const (
	snapshotRight = "vm.snapshot"
	snapshotRoute = keyRoute + "/snapshots"
)

var snapshotPages = []page{
	onMachine(page{at: "snapshots/new", show: askSnapshot, send: makeSnapshot, asks: []string{"POST " + snapshotRoute}}),
	onMachine(page{at: "snapshots/{snapshot}", show: askWords, send: keepWords, asks: []string{"GET " + snapshotRoute, "PUT " + snapshotRoute + "/{snapname}"}}),
	onMachine(page{at: "snapshots/{snapshot}/back", show: askBack, send: goBack, asks: []string{"GET " + snapshotRoute, "POST " + snapshotRoute + "/{snapname}"}}),
	onMachine(page{at: "snapshots/{snapshot}/delete", show: askSnapshotGone, send: snapshotGone, asks: []string{"GET " + snapshotRoute, "DELETE " + snapshotRoute}}),
}

// snapshot is a state that a machine can go back to.
type snapshot struct {
	Name, Description string
	Taken             float64 `json:"snaptime"`
	Memory            any     `json:"vmstate"`
}

// made is when it was made. With its name, that tells it from another one.
func (s snapshot) made() string { return strconv.FormatFloat(s.Taken, 'f', -1, 64) }

func (s snapshot) at() ui.Time {
	if s.Taken == 0 {
		return ui.Time{}
	}
	return ui.Time(time.Unix(int64(s.Taken), 0))
}

func (s snapshot) hasMemory() bool { return s.Memory == true || s.Memory == 1.0 }

func (v *visit) snapshots(m machine) ([]snapshot, *problem) {
	answer, no := ask[data[struct{ Snapshots []snapshot }]](v, get(m.keyed("/snapshots")...))
	return answer.Data.Snapshots, no
}

func askSnapshot(v *visit) templ.Component {
	return v.forRight("Make a snapshot", snapshotRight, func(m machine) templ.Component { return newSnapshotPage(v, m) })
}

// forRight opens a page about a machine for who holds a right.
func (v *visit) forRight(title, right string, show func(machine) templ.Component) templ.Component {
	m, no := v.machine()
	switch {
	case no != nil:
		return v.failed(no)
	case !v.mayTo(m, right):
		return v.failed(v.lacks(right))
	}
	v.title = title
	return show(m)
}

func makeSnapshot(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	body := map[string]any{"name": v.typed("name"), "description": v.lines("description")}
	if !m.container() {
		body["vmstate"] = v.typed("vmstate") == "yes"
	}
	if _, no := ask[none](v, post(m.keyed("/snapshots")...).with(body)); no != nil {
		return v.again(no)
	}
	return v.done(m.page(), "The snapshot “"+v.typed("name")+"” is being made.", follows)
}

// onSnapshot is forRight for a page about one snapshot. Its name can belong to
// another one since a form was made, so a form also has when it was taken.
func (v *visit) onSnapshot(title string, show func(machine, snapshot) templ.Component) templ.Component {
	return v.forRight(title, snapshotRight, func(m machine) templ.Component {
		all, no := v.snapshots(m)
		if no != nil {
			return v.failed(no)
		}
		i := slices.IndexFunc(all, func(s snapshot) bool { return s.Name == v.param("snapshot") })
		switch {
		case i < 0:
			return v.failed(&problem{status: http.StatusNotFound, kind: asPage, say: "There is no such snapshot.", link: m.link(m.Name)})
		case v.form != nil && v.typed("made") != all[i].made():
			return v.failed(&problem{status: http.StatusConflict, kind: asPage, sure: true, say: "Another snapshot has this name now.", do: "Look at it before you go on.", link: m.link(m.Name)})
		}
		return show(m, all[i])
	})
}

func askWords(v *visit) templ.Component {
	return v.onSnapshot("Describe a snapshot", func(m machine, s snapshot) templ.Component { return snapshotWordsPage(v, m, s) })
}

func keepWords(v *visit) templ.Component {
	return v.onSnapshot("Describe a snapshot", func(m machine, s snapshot) templ.Component {
		if _, no := ask[none](v, put(m.keyed("/snapshots/", s.Name)...).with(map[string]string{"description": v.lines("description")})); no != nil {
			return v.again(no)
		}
		return v.done(m.page(), "The words are kept.", "")
	})
}

func askBack(v *visit) templ.Component {
	return v.onSnapshot("Go back to a snapshot", func(m machine, s snapshot) templ.Component { return backPage(v, m, s) })
}

func goBack(v *visit) templ.Component {
	return v.onSnapshot("Go back to a snapshot", func(m machine, s snapshot) templ.Component {
		if !v.named(m.Name) {
			return backPage(v, m, s)
		}
		if _, no := ask[none](v, post(m.keyed("/snapshots/", s.Name)...)); no != nil {
			return v.again(no)
		}
		return v.done(m.page(), m.Name+" goes back to “"+s.Name+"”.", follows)
	})
}

func askSnapshotGone(v *visit) templ.Component {
	return v.onSnapshot("Delete a snapshot", func(m machine, s snapshot) templ.Component { return snapshotGonePage(v, m, s) })
}

func snapshotGone(v *visit) templ.Component {
	return v.onSnapshot("Delete a snapshot", func(m machine, s snapshot) templ.Component {
		if _, no := ask[none](v, del(m.keyed("/snapshots")...).where("name", s.Name)); no != nil {
			return v.again(no)
		}
		return v.done(m.page(), "The snapshot “"+s.Name+"” is being deleted.", follows)
	})
}
