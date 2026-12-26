package portal

import (
	"slices"
	"strconv"
	"strings"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// changing is the way to a form that changes one thing about a database. was is what the
// form showed of it. One that waits, or that somebody deletes, leads to its page.
func (v *visit) changing(title string, page func(*visit, database) templ.Component) templ.Component {
	d, _, no := v.databaseToChange()
	switch {
	case no != nil:
		return v.failed(no)
	case !d.isUsable():
		return v.goTo(d.at(v))
	case d.offer == nil:
		return v.failed(lacksDatabases().back(v, d.link(v)))
	}
	v.title = title + d.Name
	return page(v, d)
}

// change sends one change of a database. was says what the form showed must be so still,
// because the form would undo what somebody else has done meanwhile.
func (v *visit) changeDatabase(was func(database) string, what string, to any, said string) templ.Component {
	d, _, no := v.databaseToChange()
	if no != nil {
		return v.failed(no)
	}
	if v.typed("was") != was(d) {
		return v.again(changed())
	}
	began, no := ask[accepted](v, patch(d.route(v)...).with(map[string]any{what: to}))
	switch {
	case no != nil:
		return v.again(no.ofDatabase(v, d.link(v)))
	case !bool(began):
		return v.done(d.at(v), "This is how it was already.", "Nothing was changed.")
	}
	return v.done(d.at(v), strings.ReplaceAll(said, "$", d.Name), "")
}

func (d database) wasAccess() string    { return strings.Join(d.Allowed.values(), " ") }
func (d database) wasSize() string      { return d.Size.Name }
func (d database) wasStorage() string   { return strconv.Itoa(d.StorageGB) }
func (d database) wasInstances() string { return strconv.Itoa(d.Instances) }

func askAccess(v *visit) templ.Component {
	return v.changing("Who may connect to ", func(v *visit, d database) templ.Component {
		return accessPage(v, d, v.mayConnect(d.offer, d.Allowed))
	})
}

func changeAccess(v *visit) templ.Component {
	return v.changeDatabase(database.wasAccess, "allowed", v.lets(), "The list of $ is written. It holds as soon as the database has it.")
}

func askDatabaseSize(v *visit) templ.Component { return v.changing("Size of ", databaseSizePage) }

func changeDatabaseSize(v *visit) templ.Component {
	return v.changeDatabase(database.wasSize, "size", v.typed("size"), "$ gets the size "+v.typed("size")+".")
}

func askStorage(v *visit) templ.Component { return v.changing("Storage of ", storagePage) }

func changeStorage(v *visit) templ.Component {
	n, no := v.wholeNumber("storageGb")
	if no != nil {
		return v.again(no)
	}
	return v.changeDatabase(database.wasStorage, "storageGb", n, "$ gets "+strconv.Itoa(n)+" GiB of storage.")
}

func askInstances(v *visit) templ.Component { return v.changing("Instances of ", instancesPage) }

func changeInstances(v *visit) templ.Component {
	n, no := v.wholeNumber("instances")
	if no != nil {
		return v.again(no)
	}
	return v.changeDatabase(database.wasInstances, "instances", n, "$ gets "+count(n, "instance")+".")
}

func askNewerVersion(v *visit) templ.Component {
	return v.changing("Newer version for ", func(v *visit, d database) templ.Component {
		if d.Newer == "" {
			return v.goTo(d.at(v))
		}
		return newerVersionPage(v, d)
	})
}

func installNewerVersion(v *visit) templ.Component {
	return v.changeDatabase(func(d database) string { return d.Newer }, "image", v.typed("was"), "$ gets PostgreSQL "+v.typed("was")+".")
}

func showDatabaseBackups(v *visit) templ.Component {
	d, _, no := v.database()
	if no != nil {
		return v.failed(no)
	}
	if d.isBeingMade() {
		return v.goTo(d.at(v))
	}
	w, no := v.window(d)
	if no != nil {
		return v.failed(no)
	}
	v.title = "Backups of " + d.Name
	return databaseBackupsPage(v, d, w)
}

func takeDatabaseBackup(v *visit) templ.Component {
	d, _, no := v.database()
	if no != nil {
		return v.failed(no)
	}
	at := d.at(v, "backups")
	if _, no := ask[none](v, post(d.route(v, "/backups")...)); no != nil {
		if no.code == "UNREACHABLE" { // the order may have arrived, and only its answer not
			no.kind, no.sure = asPage, false
			no.say, no.do = "Nobody knows whether a backup is being taken.", "The databases did not answer. Look at the list of backups in some minutes."
		}
		return v.again(no.back(v, ui.Link{Word: "Backups of " + d.Name, To: at}))
	}
	return v.done(at, "A backup of "+d.Name+" is being taken.", "")
}

// takesNoBackup says that a last backup cannot be had now, or that a deletion waits for one
// already. Only then may somebody leave it out: it is the safer way.
func (d database) takesNoBackup() bool {
	return d.waitsForBackup() || d.serving() == 0 || d.hasStopped() && d.isBeingDeleted()
}

// leavesNothing says that no backup outlives it, because it was never ready.
func (d database) leavesNothing() bool { return d.isBeingMade() && d.Backups.From.IsZero() }

const withoutBackup = "without"

func askDatabaseGone(v *visit) templ.Component {
	d, _, no := v.databaseToChange()
	if no != nil {
		return v.failed(no)
	}
	if d.isKept() {
		return v.goTo(d.at(v))
	}
	v.title = "Delete " + d.Name
	return databaseGonePage(v, d)
}

// deleteDatabase deletes it, goes on with a deletion that stopped, or ends the wait for its
// last backup. While the database still stands, a deletion begins anew and takes a backup of
// its own: people may have worked with it since the one that stopped took one, if it did.
// The same form once more changes nothing: the route answers with the database
// as it is, and never takes the backups.
func deleteDatabase(v *visit) templ.Component {
	d, _, no := v.databaseToChange()
	if no != nil {
		return v.failed(no)
	}
	if !v.named(d.Name) {
		return askDatabaseGone(v)
	}
	if d.isKept() {
		return v.alreadyGone(d)
	}
	q := del(d.route(v)...).where("name", d.Name)
	switch {
	case d.isGoing() && d.hasStopped() && d.isBeingDeleted() && d.Work.CanContinue:
		q = post(d.route(v, "/continue")...) // it knows for which disks it waits
	case v.typed("backup") == withoutBackup:
		q = q.where("without", "lastBackup")
	}
	left, no := ask[data[database]](v, q)
	switch {
	case no != nil:
		return v.again(no.ofDatabase(v, d.link(v)))
	case left.Data.isKept() && left.Data.State == "kept":
		return v.alreadyGone(left.Data)
	case d.leavesNothing():
		return v.done(toDatabases.To, d.Name+" is being deleted.", "It is in the list until that is done.")
	}
	return v.done(d.at(v), d.Name+" is being deleted.", "")
}

func (v *visit) alreadyGone(d database) templ.Component {
	if d.isPurged() {
		return v.goTo(d.at(v)) // which says what becomes of its backups
	}
	return v.done(d.at(v), d.Name+" is deleted already.", "Its backups are kept until "+d.keptUntil().String()+".")
}

// goes is what a deletion takes, and what stays.
func (d database) goes() ui.Changes {
	if d.leavesNothing() {
		return ui.Changes{{Is: ui.Text("The database goes. It was never ready, so there is nothing to keep of it."), Sign: ui.Goes}}
	}
	out := ui.Changes{{Is: ui.Text("The database goes, with its disks. Nobody can connect any more."), Sign: ui.Goes}}
	if d.Host != "" {
		out = append(out, ui.Change{Is: templ.Join(ui.Text("Its address "), ui.Mono(d.Host), ui.Text(" goes. A new database gets another one.")), Sign: ui.Goes})
	}
	stay := "Its backups stay for a while after that."
	if d.offer != nil {
		stay = "Its backups stay for " + count(d.offer.KeepDays, "day") + " after that."
	}
	return append(out, ui.Change{Is: ui.Text(stay + " Until then you can make a new database from them. They cost nothing.")})
}

func askPurge(v *visit) templ.Component {
	d, _, no := v.databaseToChange()
	if no != nil {
		return v.failed(no)
	}
	if !d.isKept() {
		return v.goTo(d.at(v))
	}
	v.title = "Delete the backups of " + d.Name
	return purgePage(v, d)
}

// purge deletes the only copy that is left. It sends the day that the page showed, which no
// form for deleting the database itself has.
func purge(v *visit) templ.Component {
	d, _, no := v.databaseToChange()
	if no != nil {
		return v.failed(no)
	}
	if !v.named(d.Name) {
		return askPurge(v)
	}
	if _, no := ask[none](v, del(d.route(v, "/backups")...).where("name", d.Name, "keptUntil", v.typed("keptUntil"))); no != nil {
		return v.again(no.back(v, d.link(v)))
	}
	return v.done(toDatabases.To, "The backups of "+d.Name+" are being deleted.", "It is in the list until that is done.")
}

// isRunning says that a backup is being taken.
func (w window) isRunning() bool {
	return slices.ContainsFunc(w.Backups, func(b copyOf) bool { return b.State == "running" })
}
