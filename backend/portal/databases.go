package portal

import (
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// The PostgreSQL databases of a tenant, see docs/databases.md. The orders for a new one
// are in databases_order.go, also those that begin with a backup, and what changes or
// deletes one is in databases_change.go.

const (
	databasesRoute = "/api/v1/vdcs/{id}/databases"
	databaseRoute  = databasesRoute + "/{database}"

	changeDatabases = "database.manage"
)

var toDatabases = ui.Link{Word: "Databases", To: address("databases")}

func init() {
	// The list has everything about each of them, and what the platforms offer.
	const look, one, change = "GET " + databasesRoute, "{vdc}/{database}", "PATCH " + databaseRoute
	backups, publicIPs := "GET "+databaseRoute+"/backups", "GET /api/v1/vdcs/{id}/public-ips"
	add(area{path: "databases", title: "Databases", menu: services, order: 10, needs: "database.view", when: func(v *visit) bool { return slices.Contains(v.vdc.Offers, "databases") },
		pages: []page{
			{show: databases, asks: []string{look}},
			{at: "{vdc}/new", show: askNewDatabase, send: makeDatabase, asks: []string{look, publicIPs, "POST " + databasesRoute}},
			{at: one, show: oneDatabase, asks: []string{look}},
			{at: one + "/certificate", show: databaseCertificate, asks: []string{look}},
			{at: one + "/password", send: showLogin, asks: []string{look, "POST " + databaseRoute + "/password/show"}},
			{at: one + "/password/new", show: askNewLogin, send: newLogin, asks: []string{look, "POST " + databaseRoute + "/password/reset"}},
			{at: one + "/continue", send: goOnWithDatabase, asks: []string{look, "POST " + databaseRoute + "/continue"}},
			{at: one + "/access", show: askAccess, send: changeAccess, asks: []string{look, publicIPs, change}},
			{at: one + "/size", show: askDatabaseSize, send: changeDatabaseSize, asks: []string{look, change}},
			{at: one + "/storage", show: askStorage, send: changeStorage, asks: []string{look, change}},
			{at: one + "/instances", show: askInstances, send: changeInstances, asks: []string{look, change}},
			{at: one + "/update", show: askNewerVersion, send: installNewerVersion, asks: []string{look, change}},
			{at: one + "/backups", show: showDatabaseBackups, send: takeDatabaseBackup, asks: []string{look, backups, "POST " + databaseRoute + "/backups"}},
			{at: one + "/backups/delete", show: askPurge, send: purge, asks: []string{look, "DELETE " + databaseRoute + "/backups"}},
			{at: one + "/restore", show: askRestoredDatabase, send: restoreDatabase, asks: []string{look, backups, publicIPs, "POST " + databasesRoute}},
			{at: one + "/delete", show: askDatabaseGone, send: deleteDatabase, asks: []string{look, "DELETE " + databaseRoute, "POST " + databaseRoute + "/continue"}},
		}, words: map[string]words{
			"NAME_TAKEN":      {field: "name", sure: true},
			"RANGE":           {field: "allowed", sure: true},
			"NOT_OFFERED":     {field: "allowed", sure: true},
			"NOT_READY":       {sure: true, kind: asPage},
			"BUSY":            {sure: true, kind: asPage},
			"NOTHING_STOPPED": {sure: true, kind: asPage},
			"NOT_PROTECTED":   {say: "There is no backup of it to begin with yet.", do: "The first one is taken as soon as a database is ready.", sure: true, kind: asPage},
			"OTHER_PLATFORM":  {sure: true, kind: asPage},
			"IN_USE":          {do: "Wait until that is done.", sure: true, kind: asPage},
			"NOT_KEPT":        {sure: true, kind: asPage},
			"KEPT_UNTIL":      {say: "Somebody changed this meanwhile.", do: "Look at it again, and send the form once more.", sure: true, kind: asChanged},
			"UNREACHABLE":     {say: "The databases cannot be reached at the moment.", do: "They may serve all the same. Try again in some minutes.", sure: true, kind: asPaused},
			"LOST":            {sure: true, kind: asPage},
			"TENANT_ONLY":     {say: "Only people of the tenant may see or change this password.", sure: true, kind: asPage},
			"UNKNOWN":         {say: "Nobody knows whether the password was changed.", do: "Show it to see which one holds.", kind: asPage},
		}})
}

var noDatabases = words{say: "The provider has not opened databases for this virtual datacenter.", do: "Ask the provider for it.", sure: true, kind: asPage}

// databaseSize is a size that the provider offers. A database keeps the figures it was
// made with.
type databaseSize struct {
	Name     string
	VCPUs    int
	MemoryMB int
	Price    *float64 // of one instance in an hour, for who may see costs
}

func (s databaseSize) words() string {
	return cores(float64(s.VCPUs)) + ", " + sizeWord(float64(s.MemoryMB)) + " of memory"
}

// admitted is who may connect to a database.
type admitted struct {
	Addresses []struct{ ID, Address string }
	Networks  []struct{ ID, Name, CIDR string }
	Shared    bool
	Leaving   bool // what was taken off may still get through
}

func (a admitted) isNobody() bool { return len(a.Addresses)+len(a.Networks) == 0 && !a.Shared }

// database is one as its tenant reads it. Kept says until when the backups of one that
// was deleted stay, in the words of the route, because it wants them back like that.
type database struct {
	ID, Name, Platform   string
	State, Problem       string
	Version, Newer       string
	Size                 databaseSize
	StorageGB, Instances int
	// Has is what the cluster has. Size and Instances are what somebody asked for last, and
	// can have found no room. It is nil before anything did.
	Has *struct {
		Size      databaseSize
		Instances int
	}
	Serving              *int // nil while nobody can look
	Host, User, Database string
	Port                 int
	CA                   string
	Allowed              admitted
	DiskPercent          *int
	Backups              struct {
		From, Last time.Time
		Problem    string
	}
	Source *struct {
		Database, Name string
		At             *time.Time
	} `json:"restoredFrom"`
	Gone  *time.Time `json:"deletedAt"` // since then nobody works with it, also when its deletion stopped
	Kept  string     `json:"keptUntil"`
	Made  time.Time  `json:"createdAt"`
	Ready *time.Time `json:"readyAt"`
	Work  *struct {
		Kind, Title, Status string
		CanContinue         bool
		Steps               []struct{ Title, Status string }
	}

	offer *platformOffer // what its platform has, or nil when the provider has closed it
}

// platformOffer is what one cluster of the provider has for a virtual datacenter.
type platformOffer struct {
	Platform, Name string
	Ready          bool
	Versions       []string
	Sizes          []databaseSize
	Instances      []int
	Days, KeepDays int
	Limits, Used   amounts
	Allow          struct{ Addresses, Networks, Shared bool }
	StoragePrice   *float64 // of one GiB in an hour
	Currency       string
}

type amounts struct{ Databases, VCPUs, MemoryMB, StorageGB int }

// allDatabases are those of a virtual datacenter, with what it may have.
type allDatabases struct {
	Offers    []platformOffer
	Databases []database
}

func (v *visit) databases() (allDatabases, *problem) {
	answer, no := ask[data[allDatabases]](v, get("/api/v1/vdcs/", v.vdc.ID, "/databases"))
	all := answer.Data
	for i, d := range all.Databases {
		if at := slices.IndexFunc(all.Offers, func(o platformOffer) bool { return o.Platform == d.Platform }); at >= 0 {
			all.Databases[i].offer = &all.Offers[at]
		}
	}
	return all, no
}

// database returns the one that a page is about, and all others beside it.
func (v *visit) database() (database, allDatabases, *problem) {
	all, no := v.databases()
	if no != nil {
		return database{}, all, no
	}
	i := slices.IndexFunc(all.Databases, func(d database) bool { return d.ID == v.param("database") })
	if i < 0 {
		return database{}, all, v.gone()
	}
	return all.Databases[i], all, nil
}

// databaseToChange is database for a page that changes it.
func (v *visit) databaseToChange() (database, allDatabases, *problem) {
	d, all, no := v.database()
	if no == nil && !v.may(changeDatabases) {
		no = v.lacks(changeDatabases)
	}
	return d, all, no
}

func (d database) at(v *visit, more ...string) string {
	return address(append([]string{"databases", v.vdc.ID, d.ID}, more...)...)
}

func (d database) link(v *visit) ui.Link { return ui.Link{Word: d.Name, To: d.at(v)} }

// route has the pieces of the path to its routes.
func (d database) route(v *visit, more ...string) []string {
	return append([]string{"/api/v1/vdcs/", v.vdc.ID, "/databases/", d.ID}, more...)
}

func (d database) isKept() bool { return d.Kept != "" }

// keptUntil is that day for people.
func (d database) keptUntil() ui.Time {
	at, _ := time.Parse(time.RFC3339, d.Kept)
	return ui.Time(at)
}

func (d database) doesWork(kinds ...string) bool {
	return d.Work != nil && slices.Contains(kinds, d.Work.Kind)
}

func (d database) isBusy() bool { return d.Work != nil && d.Work.Status == "running" }

// hasStopped says that the last work did not get to its end. The database may serve all
// the same.
func (d database) hasStopped() bool {
	return d.Work != nil && d.Work.Status != "running" && d.Work.Status != "done"
}

func (d database) isBeingMade() bool    { return d.Ready == nil }
func (d database) isBeingDeleted() bool { return d.doesWork("delete", "deleteNow", "forget") }
func (d database) isPurged() bool       { return d.doesWork("purge") }

// isGoing says that its deletion has begun in the cluster. Before that a deletion has
// changed nothing, whatever its work did.
func (d database) isGoing() bool { return d.Gone != nil && !d.isKept() }

// isUsable says that somebody can connect to it, or change it.
func (d database) isUsable() bool {
	return d.Ready != nil && !d.isKept() && !d.isGoing() && !(d.isBusy() && d.isBeingDeleted())
}

// canChange says that a change would begin: nothing else is being done with it, and the
// provider has not closed the platform.
func (d database) canChange() bool { return d.isUsable() && !d.isBusy() && d.offer != nil }

func (d database) state() templ.Component {
	switch d.State {
	case "creating":
		return ui.State(ui.Busy, "Being made")
	case "restoring":
		return ui.State(ui.Busy, "Being restored")
	case "changing":
		return ui.State(ui.Busy, "Being changed")
	case "deleting":
		if d.isKept() {
			return ui.State(ui.Busy, "Its backups are being deleted")
		}
		return ui.State(ui.Busy, "Being deleted")
	case "ready":
		return ui.State(ui.On, "Ready")
	case "degraded":
		return ui.State(ui.Care, "Serves, but "+strconv.Itoa(d.serving())+" of "+count(d.Instances, "instance")+" run")
	case "down":
		return ui.State(ui.Wrong, "Does not answer")
	case "full":
		return ui.State(ui.Wrong, "The disk is full")
	case "kept":
		return ui.State(ui.Off, "Deleted")
	case "lost":
		return ui.State(ui.Wrong, "Not where it was")
	case "failed":
		switch {
		case d.isKept():
			return ui.State(ui.Wrong, "Not all backups are deleted")
		case d.isBeingMade():
			return ui.State(ui.Wrong, "Not made")
		case d.serving() > 0:
			return ui.State(ui.Care, "The last work stopped")
		}
		return ui.State(ui.Wrong, "The last work stopped")
	}
	return ui.State(ui.Care, "Not known")
}

// now is what it has. What somebody asked for last can have found no room.
func (d database) now() (databaseSize, int) {
	if d.Has != nil {
		return d.Has.Size, d.Has.Instances
	}
	return d.Size, d.Instances
}

func (d database) serving() int {
	if d.Serving == nil {
		return 0
	}
	return *d.Serving
}

// serves says beside the state whether the database works, where the state does not tell.
// It is empty when there is nothing to say.
func (d database) serves() string {
	if d.State != "failed" && d.State != "changing" || d.isBeingMade() || d.isKept() {
		return ""
	}
	_, of := d.now()
	switch n := d.serving(); {
	case d.Serving == nil:
		return "Nobody can see at the moment whether it serves"
	case n == 0:
		return "No instance serves"
	case n == 1 && of == 1:
		return "It serves"
	default:
		return strconv.Itoa(n) + " of " + count(of, "instance") + " serve"
	}
}

// trouble is what somebody should know before anything else.
func (d database) trouble() ui.Note {
	n := ui.Note{Kind: ui.Wrong, Title: sentence(d.Problem)}
	switch d.State {
	case "failed":
		if d.serving() > 0 {
			n.Kind = ui.Care
		}
		switch {
		case d.isPurged():
			n.Text = "Some of them may be gone already, so nobody can go back to them."
		case d.isGoing():
			n.Text = "Nobody knows how much of it is gone already."
		case d.isBeingMade():
			n.Text = "Nobody can connect to it. Go on with it, or delete it and make another one."
		case d.isBeingDeleted() && d.serving() > 0:
			n.Text = "Nothing about it has changed. To keep it, nothing is left to do."
		case d.isBeingDeleted():
			n.Text = "Its deletion has not begun."
		case d.foundNoRoom():
			n.Text = "It goes on as it was. Try again later, or change something else: that gives this one up."
		default:
			n.Text = "Another change takes this one along."
		}
	case "down":
		n.Text = "Nobody can connect. An instance that stopped starts again by itself, mostly within minutes. If it stays so, ask the provider."
	case "full":
		n.Text = "PostgreSQL has stopped, and goes on by itself as soon as there is room."
	case "degraded":
		n.Kind, n.Text = ui.Care, "Everybody can connect. As long as an instance is missing, one more that fails can be an outage."
	case "unknown":
		n.Kind, n.Text = ui.Care, "It may serve all the same."
	case "lost":
		n.Text = "Nothing is made in its place by itself, because an empty database there would be worse."
	default:
		return ui.Note{}
	}
	return n
}

// steps are those of the last work.
func (d database) steps() (out ui.Steps) {
	for _, s := range d.Work.Steps {
		step := ui.Step{Is: ui.Off, Word: "Waits", What: s.Title}
		switch s.Status {
		case "done":
			step.Is, step.Word = ui.On, "Done"
		case "running":
			step.Is, step.Word = ui.Busy, "Runs"
		case "failed":
			step.Is, step.Word = ui.Wrong, "Failed"
		case "stopped", "interrupted":
			step.Is, step.Word = ui.Care, "Cut off"
		}
		out = append(out, step)
	}
	return out
}

// foundNoRoom says that a change stopped before anything of it was done.
func (d database) foundNoRoom() bool {
	return d.hasStopped() && d.doesWork("size", "instances") && len(d.Work.Steps) > 0 && d.Work.Steps[0].Status != "done"
}

// waitsForBackup says that a deletion still takes its last backup, which can take hours.
func (d database) waitsForBackup() bool {
	return d.isBusy() && d.doesWork("delete") && len(d.Work.Steps) > 0 && d.Work.Steps[0].Status != "done"
}

// where is what somebody types into a program.
func (d database) where() string {
	if a, err := netip.ParseAddr(d.Host); err == nil {
		return netip.AddrPortFrom(a, uint16(d.Port)).String()
	}
	return d.Host + ":" + strconv.Itoa(d.Port)
}

func (d database) certificate() string { return d.Name + ".crt" }

// line opens the database on a machine that has the certificate.
func (d database) line() string {
	return `psql "host=` + d.Host + " port=" + strconv.Itoa(d.Port) + " dbname=" + d.Database + " user=" + d.User + " sslmode=verify-ca sslrootcert=" + d.certificate() + `"`
}

// databaseSentences are what the routes say without a code of its own.
var databaseSentences = []reading{
	{like: regexp.MustCompile(`^There is no such (network|public address)$`), fields: []string{"allowed"}, say: "This $1 is not there any more."},
}

// limited is what a limit of the provider says no to.
type limited struct {
	Limit           string
	Of, Used, Asked int
}

// ofDatabase puts a refusal into words that fit the form it came from.
func (no *problem) ofDatabase(v *visit, where ui.Link) *problem {
	if no != nil && no.code == "DATABASE_LIMIT" {
		var l limited
		no.tells(&l)
		no.say, no.do, no.sure = l.words(), "Take less, or ask the provider for more.", true
	}
	return no.read(databaseSentences).back(v, where)
}

func (l limited) words() string {
	word := func(n int) string { return strconv.Itoa(n) + " GiB" }
	what := "Storage"
	switch l.Limit {
	case "databases":
		return "You have all " + count(l.Of, "database") + " that you may have here."
	case "vcpus":
		what, word = "Processors", func(n int) string { return cores(float64(n)) }
	case "memoryMb":
		what, word = "Memory", func(n int) string { return sizeWord(float64(n)) }
	}
	return what + ": this takes " + word(l.Asked) + ", and " + word(max(0, l.Of-l.Used)) + " of " + word(l.Of) + " are left."
}

func databases(v *visit) templ.Component {
	all, no := v.databases()
	if no != nil {
		return v.failed(no)
	}
	return databasesPage(v, all)
}

// used is how many databases there are of how many.
func (a allDatabases) used() (used, most int) {
	for _, o := range a.Offers {
		used, most = used+o.Used.Databases, most+o.Limits.Databases
	}
	return used, most
}

// open are the platforms on which somebody can make a database now.
func (a allDatabases) open() (out []platformOffer) {
	for _, o := range a.Offers {
		if o.Ready {
			out = append(out, o)
		}
	}
	return out
}

// split tells the databases that are there from those of which only backups are left.
func (a allDatabases) split() (there, kept []database) {
	for _, d := range a.Databases {
		if d.isKept() {
			kept = append(kept, d)
		} else {
			there = append(there, d)
		}
	}
	return there, kept
}

func (a allDatabases) isBusy() bool { return slices.ContainsFunc(a.Databases, database.isBusy) }

func oneDatabase(v *visit) templ.Component {
	d, _, no := v.database()
	if no != nil {
		return v.failed(no)
	}
	v.title = d.Name
	if d.isKept() {
		return wholeDatabase(d, keptDatabasePage(v, d))
	}
	return wholeDatabase(d, databasePage(v, d))
}

func databaseCertificate(v *visit) templ.Component {
	d, _, no := v.database()
	if no != nil {
		return v.failed(no)
	}
	if d.CA == "" {
		return v.goTo(d.at(v))
	}
	return v.saves(d.certificate(), "application/x-pem-file", []byte(d.CA))
}

// login is what the routes for the password answer.
type login struct{ User, Password, URI string }

func showLogin(v *visit) templ.Component { return v.login("/password/show", "Password of ") }

func askNewLogin(v *visit) templ.Component {
	d, _, no := v.databaseToChange()
	if no != nil {
		return v.failed(no)
	}
	if v.form == nil && !d.isUsable() {
		return v.goTo(d.at(v))
	}
	v.title = "New password for " + d.Name
	return newLoginPage(v, d)
}

func newLogin(v *visit) templ.Component { return v.login("/password/reset", "New password of ") }

// login asks for the password and shows it in the answer to the form, and in no other page.
func (v *visit) login(route, title string) templ.Component {
	d, _, no := v.database()
	if no != nil {
		return v.failed(no)
	}
	got, no := ask[data[login]](v, post(d.route(v, route)...))
	if no != nil {
		return v.again(no.back(v, d.link(v)))
	}
	v.title = title + d.Name
	return loginPage(v, d, got.Data)
}

func goOnWithDatabase(v *visit) templ.Component {
	d, _, no := v.database()
	if no != nil {
		return v.failed(no)
	}
	// Whoever goes on with a deletion types the name for it, also when somebody else began it.
	if d.hasStopped() && d.isBeingDeleted() {
		return v.goTo(d.at(v, "delete"))
	}
	if d.hasStopped() && d.isPurged() {
		return v.goTo(d.at(v, "backups", "delete"))
	}
	if _, no := ask[none](v, post(d.route(v, "/continue")...)); no != nil {
		return v.again(no.back(v, d.link(v)))
	}
	return v.done(d.at(v), "The work on "+d.Name+" goes on.", "")
}

// lacksDatabases is for a form where the provider has not opened anything.
func lacksDatabases() *problem {
	return &problem{status: http.StatusConflict, kind: noDatabases.kind, say: noDatabases.say, do: noDatabases.do, sure: noDatabases.sure}
}

// wholeNumber returns what was typed when it is one.
func (v *visit) wholeNumber(name string) (int, *problem) {
	n, err := strconv.Atoi(strings.TrimSpace(v.typed(name)))
	if err != nil {
		return 0, wrongField(name, "Type a whole number.")
	}
	return n, nil
}
