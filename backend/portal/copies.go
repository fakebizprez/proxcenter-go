package portal

import (
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

const (
	backupsRoute  = "GET /api/v1/guests/{vmid}/backups"
	restoreRoute  = "POST /api/v1/connections/{id}/nodes/{node}/restore"
	nextRoute     = "GET /api/v1/connections/{id}/cluster/nextid"
	placeRoute    = "GET /api/v1/connections/{id}/vdc-placement"
	backupRight   = "vm.backup"
	restoreRight  = "backup.restore"
	deleteRight   = "vm.delete"
	copyRight     = "vm.clone"
	cloneRoute    = "POST " + guestRoute + "/clone"
	vzdumpRoute   = "POST /api/v1/connections/{id}/nodes/{node}/vzdump"
	hostValue     = "host"
	restoredTitle = "Restore a backup"
)

var copyPages = []page{
	onMachine(page{at: "backups/new", show: askBackup, send: backUp, asks: []string{vzdumpRoute}}),
	onMachine(page{at: "backups/{backup}", show: askRestore, asks: []string{backupsRoute}}),
	onMachine(page{at: "backups/{backup}/new", show: askRestoreNew, send: restoreNew, asks: []string{backupsRoute, nextRoute, placeRoute, restoreRoute}}),
	onMachine(page{at: "backups/{backup}/replace", show: askReplace, send: replace, asks: []string{backupsRoute, restoreRoute}}),
	onMachine(page{at: "copy", show: askCopy, send: makeCopy, asks: []string{nextRoute, cloneRoute}}),
}

// backup is one of a machine, on a Backup Server.
type backup struct {
	ID, Source, Datastore, Namespace string
	Server                           string  `json:"pbsId"`
	Path                             string  `json:"backupPath"`
	Time                             float64 `json:"backupTime"`
	Size                             string  `json:"sizeFormatted"`
	Check                            *check  `json:"verification"`
	Comment                          string
}

func (b backup) at() ui.Time {
	if b.Time == 0 {
		return ui.Time{}
	}
	return ui.Time(time.Unix(int64(b.Time), 0))
}

// name is what a backup is called: the moment it was made.
func (b backup) name() string { return b.at().String() }

func (v *visit) backups(m machine) (list []backup, no *problem) {
	kind := "vm"
	if m.container() {
		kind = "ct"
	}
	answer, no := ask[data[struct{ Backups []backup }]](v, get("/api/v1/guests/", m.ID, "/backups").where("connectionId", m.Connection, "type", kind, "node", m.Node))
	return answer.Data.Backups, no
}

// mayRestore reports whether somebody may use a backup for a new machine. The
// route asks for both rights on the host.
func (v *visit) mayRestore(m machine) bool {
	return v.mayOnNode(m, backupRight) && v.mayOnNode(m, restoreRight)
}

func askBackup(v *visit) templ.Component {
	m, no := v.machine()
	switch {
	case no != nil:
		return v.failed(no)
	case !v.mayOnNode(m, backupRight):
		return v.failed(v.lacks(backupRight))
	}
	v.title = "Back up " + m.Name
	return newBackupPage(v, m)
}

func backUp(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	body := map[string]any{"vmid": m.ID, "storage": v.typed("storage"), "notes": v.typed("notes")}
	if _, no := ask[none](v, post("/api/v1/connections/", m.Connection, "/nodes/", m.Node, "/vzdump").with(body)); no != nil {
		return v.again(no)
	}
	return v.done(m.page(), m.Name+" is being backed up.", "It goes on running meanwhile. "+follows)
}

// onBackup opens a page about one backup, for who may restore it.
func (v *visit) onBackup(show func(machine, backup) templ.Component) templ.Component {
	m, no := v.machine()
	switch {
	case no != nil:
		return v.failed(no)
	case !v.mayOnNode(m, backupRight):
		return v.failed(v.lacks(backupRight))
	case !v.mayOnNode(m, restoreRight):
		return v.failed(v.lacks(restoreRight))
	}
	v.title = restoredTitle
	all, no := v.backups(m)
	if no != nil {
		return v.failed(no)
	}
	i := slices.IndexFunc(all, func(b backup) bool { return b.ID == v.param("backup") })
	if i < 0 {
		return v.failed(&problem{status: http.StatusNotFound, kind: asPage, say: "There is no such backup.", link: m.link(m.Name)})
	}
	return show(m, all[i])
}

func askRestore(v *visit) templ.Component {
	return v.onBackup(func(m machine, b backup) templ.Component { return restorePage(v, m, b) })
}

// fresh settles what a new machine needs before its form is sent the first time:
// its number, and with a host also where it goes. The form that comes back keeps
// the number unless somebody took it meanwhile.
func (v *visit) fresh(m machine) (number string, no *problem) {
	type answer struct {
		Data      float64
		Available bool
	}
	next := get("/api/v1/connections/", m.Connection, "/cluster/nextid")
	if typed := v.typed("number"); typed != "" {
		if mine, no := ask[answer](v, next.where("vmid", typed)); no == nil && mine.Available {
			return typed, nil
		}
	}
	free, no := ask[answer](v, next)
	return strconv.FormatFloat(free.Data, 'f', -1, 64), no
}

func askRestoreNew(v *visit) templ.Component {
	return v.onBackup(func(m machine, b backup) templ.Component {
		number, no := v.fresh(m)
		if no != nil {
			return v.failed(no)
		}
		host, no := v.host()
		if no != nil {
			return v.failed(no)
		}
		return restoreNewPage(v, m, b, number, v.conceals(hostValue, host))
	})
}

// asRestore is what a restore says about the backup.
func (b backup) asRestore(m machine, more map[string]any) map[string]any {
	body := map[string]any{"type": m.Kind, "pbsBackup": map[string]string{"pbsId": b.Server, "datastore": b.Datastore, "namespace": b.Namespace, "backupPath": b.Path}}
	for name, value := range more {
		body[name] = value
	}
	return body
}

func restoreNew(v *visit) templ.Component {
	return v.onBackup(func(m machine, b backup) templ.Component {
		host, no := v.concealed(hostValue)
		if no != nil {
			return v.failed(no)
		}
		// Its cards get addresses of their own, because the other machine is still there.
		body := b.asRestore(m, map[string]any{"vmid": v.typed("number"), "name": v.typed("name"), "storage": v.typed("storage"), "unique": true})
		if _, no := ask[none](v, post("/api/v1/connections/", m.Connection, "/nodes/", host, "/restore").with(body).once()); no != nil {
			return v.again(no)
		}
		return v.done(address("machines"), v.typed("name")+" is being restored.", newOne(v.typed("number"))+offThen)
	})
}

// newOne says when a machine that was just asked for shows up.
func newOne(number string) string {
	return "It has the number " + number + " and is in the list in a moment."
}

const offThen = " It is off when it is ready."

// isAnother reports whether the number of a machine belongs to another one since
// the form was made. Everything that destroys a machine or a part of it asks this
// first.
func (v *visit) isAnother(m machine) *problem {
	if marked.Same(v.typed("is"), m.config.identity()) {
		return nil
	}
	return &problem{status: http.StatusConflict, kind: asPage, sure: true, say: "Another machine has this number now.", do: "Look at it before you go on.", link: m.link(m.Name)}
}

// stays is isAnother for who holds the right. Anybody else reads about the right
// first. It is nil when the machine is the one of the form.
func (v *visit) stays(m machine, right string) templ.Component {
	if !v.mayTo(m, right) {
		return v.failed(v.lacks(right))
	}
	if no := v.isAnother(m); no != nil {
		return v.failed(no)
	}
	return nil
}

func (m machine) is() ui.Value { return ui.Value{Name: "is", Value: m.config.identity()} }

func askReplace(v *visit) templ.Component {
	return v.onBackup(func(m machine, b backup) templ.Component {
		if !v.mayTo(m, deleteRight) {
			return v.failed(v.lacks(deleteRight))
		}
		return replacePage(v, m, b)
	})
}

func replace(v *visit) templ.Component {
	return v.onBackup(func(m machine, b backup) templ.Component {
		if no := v.isAnother(m); no != nil {
			return v.failed(no)
		}
		if !v.named(m.Name) {
			return replacePage(v, m, b)
		}
		body := b.asRestore(m, map[string]any{"vmid": m.ID, "force": true})
		if _, no := ask[none](v, post("/api/v1/connections/", m.Connection, "/nodes/", m.Node, "/restore").with(body).once()); no != nil {
			if no.kind == asUnknown || no.kind == asLost {
				return v.failed(no.replaced(m))
			}
			return v.again(no)
		}
		return v.done(m.page(), m.Name+" is being restored.", follows+" It is off when it is ready.")
	})
}

// replaced is for a replacement of which nobody knows whether it was done. The page
// for a new machine offers to make it when it is not there. This one is there in any
// case, and replacing it twice deletes what was written since the first time. So there
// is no button, and who wants it once more types the name again.
func (no *problem) replaced(m machine) *problem {
	return &problem{status: no.status, kind: asPage, say: "Nobody knows whether " + m.Name + " was replaced.",
		do:   "Look at its tasks. If there is a “Restore” from just now, it was replaced, or that still goes on. To replace it once more, start at the backup again. Everything that was written to it since is lost then." + no.askWith(),
		link: ui.Link{Word: "Look at " + m.Name + " and its tasks", To: m.page() + "#tasks"}}
}

// mayCopy also asks for the right to look at the whole cluster, because the route
// that gives a number for the copy does.
func (v *visit) mayCopy(m machine) bool {
	return v.mayTo(m, copyRight) && v.rights.Can("vm.view", authz.Connection(m.Connection))
}

func askCopy(v *visit) templ.Component {
	return v.forRight("Copy a machine", copyRight, func(m machine) templ.Component {
		number, no := v.fresh(m)
		if no != nil {
			return v.failed(no)
		}
		return copyPage(v, m, number)
	})
}

func makeCopy(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	body := map[string]any{"newid": v.number("number"), "name": v.typed("name"), "full": true}
	if _, no := ask[none](v, post(m.path("/clone")...).with(body).once()); no != nil {
		return v.again(no)
	}
	return v.done(address("machines"), v.typed("name")+" is being made.", newOne(v.typed("number"))+offThen)
}
