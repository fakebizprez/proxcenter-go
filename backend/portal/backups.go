package portal

import (
	"cmp"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// Everybody sees which machines no job backs up. The jobs are for administrators,
// and always take the whole virtual datacenter, because the route allows a tenant
// nothing else. The backups themselves are listed when they are on a Backup Server,
// and only for a role in the whole tenant: a server has those of all its places.
func init() {
	const (
		jobs   = "/api/v1/connections/{id}/backup-jobs"
		job    = jobs + "/{jobId}"
		stored = "/api/v1/pbs/{id}/backups"
	)
	add(area{path: "backups", title: "Backups", menu: services, order: 80, needs: "backup.view", pages: []page{
		{show: backups, asks: []string{"GET /api/v1/backups/coverage", "GET " + jobs, "GET " + jobs + "/runs", "GET " + stored}},
		{at: "{vdc}/jobs/new", show: askJob, send: makeJob, asks: []string{"GET " + jobs, "POST " + jobs}},
		{at: "{vdc}/jobs/{job}", show: oneJob, asks: []string{"GET " + jobs, "GET " + jobs + "/runs"}},
		{at: "{vdc}/jobs/{job}/run", send: runJob, asks: []string{"GET " + jobs, "POST " + job}},
		{at: "{vdc}/jobs/{job}/on", send: switchJob(true), asks: []string{"GET " + jobs, "PUT " + job}},
		{at: "{vdc}/jobs/{job}/off", send: switchJob(false), asks: []string{"GET " + jobs, "PUT " + job}},
		{at: "{vdc}/jobs/{job}/change", show: askJobChange, send: changeJob, asks: []string{"GET " + jobs, "PUT " + job}},
		{at: "{vdc}/jobs/{job}/delete", show: askJobGone, send: deleteJob, asks: []string{"GET " + jobs, "DELETE " + job}},
		{at: "{vdc}/stored/{server}/{kind}/{number}", show: backupsOfOne, asks: []string{"GET " + stored, "GET /api/v1/vms"}},
		{at: "{vdc}/stored/{server}/{backup}/delete", show: askBackupGone, send: deleteBackup, asks: []string{"GET " + stored, "DELETE " + stored + "/{backupId}"}},
	}})
}

// vault is a place on a Backup Server that a virtual datacenter has.
type vault struct {
	Server string `json:"pbsConnectionId"`
	Name   string `json:"pbsConnectionName"`
	// Storages are what the clusters call it.
	Storages []struct {
		Connection string `json:"pveConnectionId"`
		Name       string `json:"pveStorageName"`
	} `json:"pveStorages"`
}

// places counts what the open virtual datacenter has on a server.
func (v *visit) places(server string) (n int) {
	for _, p := range v.vdc.Backups {
		if p.Server == server {
			n++
		}
	}
	return n
}

// uncovered is what no job backs up.
type uncovered struct {
	Guests []struct {
		VMID, Type, Name, Status, Reason string
	}
	Summary struct {
		Total   int
		Ignored struct{ Tag, Grace int }
	}
	Settings struct {
		Grace float64 `json:"graceHours"`
		Tag   string  `json:"excludeTag"`
	}
	Errors []struct{}
}

func (u uncovered) names() (out []string) {
	for _, g := range u.Guests {
		out = append(out, g.Name)
	}
	slices.Sort(out)
	return out
}

// uncovered asks which machines no job backs up.
func (v *visit) uncovered() (uncovered, *problem) {
	found, no := ask[data[uncovered]](v, get("/api/v1/backups/coverage").where("connId", v.vdc.Connection))
	if no == nil && len(found.Data.Errors) > 0 {
		no = v.silent("Nobody knows which machines a backup job covers.")
	}
	return found.Data, no
}

// whyUncovered says what keeps a machine out of all jobs.
func whyUncovered(reason string) string {
	switch reason {
	case "disabled_job":
		return "The job that has it is switched off"
	case "excluded":
		return "Its job leaves it out"
	case "other_node":
		return "Its job is for another place"
	case "not_selected":
		return "The jobs take other machines"
	}
	return "No job backs it up"
}

// backupJob is a job of a tenant. It backs up everything in its pool.
type backupJob struct {
	ID       string
	Name     string `json:"comment"`
	Enabled  bool
	Schedule string
	Storage  string
	Mode     string
	Prune    any   `json:"pruneBackups"`
	Next     int64 `json:"nextRun"` // in seconds

	past pastRuns
}

// pastRuns are what is known of the last 30 days of a job. The route leaves out what
// the tenant may not see, and says so.
type pastRuns struct {
	Runs   []jobRun
	Hidden bool `json:"runsHidden"` // some had a machine that is not in the virtual datacenter
	unread bool // a host did not tell everything
}

// missing says why there may be more runs, or nothing.
func (p pastRuns) missing() string {
	var why []string
	if p.Hidden {
		why = append(why, "One that had a machine that is gone by now is not shown.")
	}
	if p.unread {
		why = append(why, "A part of the history could not be read.")
	}
	return strings.Join(why, " ")
}

// jobRun is one time that a job ran.
type jobRun struct {
	ID       string
	Start    int64
	Seconds  *int64 `json:"durationSec"`
	Origin   string // manual or scheduled
	Status   string
	StatusOf struct {
		Failed, Total int
		Reason        string
	} `json:"statusDetail"`
}

func (j backupJob) name() string { return cmp.Or(j.Name, "Backup job "+j.ID) }

func (j backupJob) at(v *visit, more ...string) string {
	return address(append([]string{"backups", v.vdc.ID, "jobs", j.ID}, more...)...)
}

// jobTarget is a storage that a job can write to.
type jobTarget struct {
	ID     string
	Server bool    `json:"isPbs"`
	Free   float64 `json:"avail"`
}

type jobList struct {
	Jobs    []backupJob
	Targets []jobTarget `json:"storages"`
}

func (v *visit) backupJobs() (jobList, *problem) {
	list, no := ask[data[jobList]](v, get("/api/v1/connections/", v.vdc.Connection, "/backup-jobs"))
	return list.Data, no
}

// backupJob returns the job that a page is about.
func (v *visit) backupJob() (backupJob, jobList, *problem) {
	list, no := v.backupJobs()
	if no != nil {
		return backupJob{}, list, no
	}
	if i := slices.IndexFunc(list.Jobs, func(j backupJob) bool { return j.ID == v.param("job") }); i >= 0 {
		return list.Jobs[i], list, nil
	}
	return backupJob{}, list, v.gone()
}

// ran reads what the jobs did in the last 30 days, by their ids.
func (v *visit) ran() (map[string]pastRuns, *problem) {
	past, no := ask[data[struct {
		Jobs []struct {
			ID string `json:"jobId"`
			pastRuns
		}
		Unread bool
	}]](v, get("/api/v1/connections/", v.vdc.Connection, "/backup-jobs/runs"))
	out := map[string]pastRuns{}
	for _, j := range past.Data.Jobs {
		j.unread = past.Data.Unread
		out[j.ID] = j.pastRuns
	}
	return out, no
}

// keptBackup is a backup on a server.
type keptBackup struct {
	ID        string
	Datastore string
	Namespace string
	Kind      string `json:"backupType"`
	Machine   string `json:"backupId"`
	Name      string `json:"vmName"`
	Made      int64  `json:"backupTime"`
	Size      float64
	Protected bool
	Check     *check `json:"verification"`
}

// ofMachine is the page with all backups of the same machine.
func (b keptBackup) ofMachine(v *visit, server string) string {
	return address("backups", v.vdc.ID, "stored", server, b.Kind, b.Machine)
}

// place is where on the server it is.
func (b keptBackup) place() string { return strings.TrimSuffix(b.Datastore+"/"+b.Namespace, "/") }

func (b keptBackup) name() string { return cmp.Or(b.Name, b.Machine) }

func (b keptBackup) number() string {
	if b.Kind == "ct" {
		return "Container " + b.Machine
	}
	return "Machine " + b.Machine
}

// check is what a Backup Server found when it last looked whether a backup can still be
// read. It is nil when it never did.
type check struct{ State string }

func (c *check) damaged() bool { return c != nil && c.State != "ok" }

// shelf is one page of the backups on a server. A page has some machines with all
// their backups, the newest first.
type shelf struct {
	vault
	Backups    []keptBackup
	Warnings   []string
	Pagination struct{ Page, PageSize, TotalItems int }

	no    *problem
	turns string // the name of the value that has the number of the page
}

// machines puts the backups of each machine together, as the route counts them: one
// that has some in two places on the server is there twice.
func (s shelf) machines() (out [][]keptBackup) {
	for _, b := range s.Backups {
		if n := len(out); n > 0 && out[n-1][0].Kind == b.Kind && out[n-1][0].Machine == b.Machine && out[n-1][0].place() == b.place() {
			out[n-1] = append(out[n-1], b)
		} else {
			out = append(out, []keptBackup{b})
		}
	}
	return out
}

// shelves reads the backups of every server that the open virtual datacenter uses.
func (v *visit) shelves() []shelf {
	var out []shelf
	for _, p := range v.vdc.Backups {
		if !slices.ContainsFunc(out, func(s shelf) bool { return s.Server == p.Server }) {
			out = append(out, shelf{vault: p, turns: "page"})
		}
	}
	var work []func()
	for i := range out {
		if i > 0 {
			out[i].turns += strconv.Itoa(i + 1)
		}
		work = append(work, func() {
			s := &out[i]
			found, no := ask[data[shelf]](v, get("/api/v1/pbs/", s.Server, "/backups").where("groupBy", "machine", "pageSize", "25", "page", cmp.Or(v.query(s.turns), "1"), "search", v.query("q")))
			s.Backups, s.Warnings, s.Pagination, s.no = found.Data.Backups, found.Data.Warnings, found.Data.Pagination, no
		})
	}
	atOnce(work...)
	return out
}

// mayOnServers reports whether somebody holds a right on the Backup Servers. A role in
// one virtual datacenter does not reach them.
func (v *visit) mayOnServers(right string) bool {
	return slices.ContainsFunc(v.vdc.Backups, func(p vault) bool { return v.rights.Can(right, authz.Resource{Kind: authz.KindPBS, ID: p.Server}) })
}

// backupsShown is everything on the first page of this area.
type backupsShown struct {
	without   uncovered
	noWithout *problem
	jobs      []backupJob
	noJobs    *problem
	noRuns    *problem
	mayJobs   bool
	shelves   []shelf
	mayStored bool
}

func backups(v *visit) templ.Component {
	p := backupsShown{mayJobs: v.mayWide("backup.job.view"), mayStored: len(v.vdc.Backups) == 0 || v.mayOnServers("backup.view")}
	var (
		list jobList
		past map[string]pastRuns
	)
	work := []func(){func() { p.without, p.noWithout = v.uncovered() }}
	if p.mayJobs {
		work = append(work, func() { list, p.noJobs = v.backupJobs() }, func() { past, p.noRuns = v.ran() })
	}
	if p.mayStored {
		work = append(work, func() { p.shelves = v.shelves() })
	}
	atOnce(work...)
	if p.noWithout != nil && p.noWithout.status == http.StatusForbidden {
		return v.failed(p.noWithout)
	}
	for _, j := range list.Jobs {
		j.past = past[j.ID]
		p.jobs = append(p.jobs, j)
	}
	return backupsPage(v, p)
}

func oneJob(v *visit) templ.Component {
	var (
		j          backupJob
		no, noRuns *problem
		past       map[string]pastRuns
	)
	atOnce(func() { j, _, no = v.backupJob() }, func() { past, noRuns = v.ran() })
	if no != nil {
		return v.failed(no)
	}
	j.past, v.title = past[j.ID], j.name()
	return jobPage(v, j, noRuns)
}

// The days on which a job can run, as Proxmox writes them.
var jobDays = []ui.Option{
	{Value: "", Word: "Every day"}, {Value: "mon..fri", Word: "Monday to Friday"}, {Value: "mon", Word: "Every Monday"}, {Value: "tue", Word: "Every Tuesday"}, {Value: "wed", Word: "Every Wednesday"},
	{Value: "thu", Word: "Every Thursday"}, {Value: "fri", Word: "Every Friday"}, {Value: "sat", Word: "Every Saturday"}, {Value: "sun", Word: "Every Sunday"},
}

// sameDays stands for a schedule that the form cannot show.
const sameDays = "same"

var dayAndTime = regexp.MustCompile(`^(?:(\S+) +)?(\d{1,2}:\d{2})$`)

// splitSchedule splits a schedule into its days and its time. known is false for one that has
// more in it.
func splitSchedule(schedule string) (day ui.Option, at string, known bool) {
	m := dayAndTime.FindStringSubmatch(strings.TrimSpace(schedule))
	if m == nil {
		return day, "", false
	}
	i := slices.IndexFunc(jobDays, func(o ui.Option) bool { return o.Value == m[1] })
	when, err := time.Parse("15:04", m[2])
	if i < 0 || err != nil {
		return day, "", false
	}
	return jobDays[i], when.Format("15:04"), true
}

func (j backupJob) when() string {
	if day, at, known := splitSchedule(j.Schedule); known {
		return day.Word + " at " + at
	}
	return j.Schedule
}

// keepPeriods are the ways to keep backups: the word of Proxmox, its field, and how the
// form and a list call it.
var keepPeriods = []struct{ option, field, label, word string }{
	{"keep-last", "keepLast", "Latest", "latest"}, {"keep-hourly", "keepHourly", "Hourly", "hourly"}, {"keep-daily", "keepDaily", "Daily", "daily"},
	{"keep-weekly", "keepWeekly", "Weekly", "weekly"}, {"keep-monthly", "keepMonthly", "Monthly", "monthly"}, {"keep-yearly", "keepYearly", "Yearly", "yearly"},
}

// kept reads how many backups a job keeps of each kind. Proxmox gives a text or an
// object.
func (j backupJob) kept() map[string]string {
	out := map[string]string{}
	switch p := j.Prune.(type) {
	case string:
		for part := range strings.SplitSeq(p, ",") {
			name, n, _ := strings.Cut(strings.TrimSpace(part), "=")
			out[name] = n
		}
	case map[string]any:
		for name, n := range p {
			if f, isNumber := n.(float64); isNumber {
				out[name] = strconv.Itoa(int(f))
			} else if text, isText := n.(string); isText {
				out[name] = text
			}
		}
	}
	return out
}

func (j backupJob) keeps() string {
	all, words := j.kept(), []string{}
	for _, p := range keepPeriods {
		if n := all[p.option]; n != "" && n != "0" {
			words = append(words, n+" "+p.word)
		}
	}
	switch {
	case len(words) > 0:
		return strings.Join(words, ", ")
	case all["keep-all"] == "1":
		return keepsAll
	}
	return asTheStorage
}

const (
	keepsAll     = "All"
	asTheStorage = "As many as the storage is set to" // for a job that says nothing about it
)

// inList is keeps for a line below the name of a job.
func (j backupJob) inList() string {
	switch j.keeps() {
	case asTheStorage:
		return "Keeps as many as the storage is set to"
	case keepsAll:
		return "Keeps all of them"
	}
	return "Keeps " + j.keeps()
}

// jobModes are what happens to a machine while it is backed up.
var jobModes = []ui.Choice{
	{Value: "snapshot", Word: "While they run", Under: "Nobody notices. The disks are saved as they were at one moment.", Chosen: true},
	{Value: "suspend", Word: "With a pause", Under: "Each machine stands still for a while. Mostly the first choice is better."},
	{Value: "stop", Word: "Switched off for it", Under: "Each machine shuts down and starts again. The safest choice for a database that nobody prepares."},
}

func (j backupJob) mode() string {
	for _, m := range jobModes {
		if m.Value == j.Mode {
			return m.Word
		}
	}
	return j.Mode
}

func askJob(v *visit) templ.Component {
	const right = "backup.job.create"
	if !v.mayWide(right) {
		return v.failed(v.lacks(right))
	}
	list, no := v.backupJobs()
	if no != nil {
		return v.failed(no)
	}
	v.title = "New backup job"
	return newJobPage(v, list.Targets)
}

// wished reads what the form of a job says. now is the job as it is, and nil for a new
// one.
func (v *visit) wished(now *backupJob) (map[string]any, *problem) {
	wish := map[string]any{"comment": strings.TrimSpace(v.typed("comment")), "storage": v.typed("storage"), "mode": v.typed("mode")}
	if v.typed("days") != sameDays {
		at, err := time.Parse("15:04", strings.TrimSpace(v.typed("time")))
		if err != nil {
			return nil, wrongField("time", "Write the time like 02:30.")
		}
		wish["schedule"] = strings.TrimSpace(v.typed("days") + " " + at.Format("15:04"))
	} else if strings.TrimSpace(v.typed("time")) != "" {
		return nil, wrongField("days", "Choose the days too.")
	}
	some := false
	for _, p := range keepPeriods {
		text := strings.TrimSpace(v.typed(p.field))
		if text == "" {
			continue
		}
		n, err := strconv.Atoi(text)
		if err != nil || n < 0 {
			return nil, wrongField(p.field, "Write a whole number.")
		}
		some = some || n > 0
		wish[p.field] = n
	}
	// The route leaves the numbers alone when there is none, so a form that takes the
	// last one away would do nothing.
	if now != nil && !some && now.keeps() != asTheStorage && now.keeps() != keepsAll {
		return nil, wrongField("keepLast", "Say how many to keep.")
	}
	return wish, nil
}

func makeJob(v *visit) templ.Component {
	wish, no := v.wished(nil)
	if no != nil {
		return v.again(no)
	}
	wish["selectionMode"], wish["pool"], wish["enabled"] = "pool", v.vdc.Pool, true
	wish["notesTemplate"] = "{{guestname}}" // or the list of backups knows only numbers
	if _, no := ask[none](v, post("/api/v1/connections/", v.vdc.Connection, "/backup-jobs").with(wish).once()); no != nil {
		return v.again(no.lost(v.back()))
	}
	return v.done(v.area.address(), "The backup job is there.", "It takes every machine of "+v.vdc.Name+", also those that come later.")
}

// jobToChange is backupJob for a page that changes or runs it.
func (v *visit) jobToChange(right string) (backupJob, jobList, *problem) {
	if !v.mayWide(right) {
		return backupJob{}, jobList{}, v.lacks(right)
	}
	return v.backupJob()
}

func askJobChange(v *visit) templ.Component {
	j, list, no := v.jobToChange("backup.job.edit")
	if no != nil {
		return v.failed(no)
	}
	v.title = "Change " + j.name()
	return jobChangePage(v, j, list.Targets)
}

func changeJob(v *visit) templ.Component {
	j, _, no := v.jobToChange("backup.job.edit")
	if no != nil {
		return v.failed(no)
	}
	wish, no := v.wished(&j)
	if no != nil {
		return v.again(no)
	}
	if _, no := ask[none](v, put("/api/v1/connections/", v.vdc.Connection, "/backup-jobs/", j.ID).with(wish)); no != nil {
		return v.again(no.lost(v.back()))
	}
	j.Name, _ = wish["comment"].(string)
	return v.done(j.at(v), j.name()+" is changed.", "")
}

func switchJob(on bool) func(*visit) templ.Component {
	return func(v *visit) templ.Component {
		j, _, no := v.jobToChange("backup.job.edit")
		if no != nil {
			return v.failed(no)
		}
		if _, no := ask[none](v, put("/api/v1/connections/", v.vdc.Connection, "/backup-jobs/", j.ID).with(map[string]bool{"enabled": on})); no != nil {
			return v.again(no.lost(v.back()))
		}
		if on {
			return v.done(j.at(v), j.name()+" is switched on.", "It runs at its next time.")
		}
		return v.done(j.at(v), j.name()+" is switched off.", "Its backups stay. No new ones are made.")
	}
}

func runJob(v *visit) templ.Component {
	j, _, no := v.jobToChange("backup.job.run")
	if no != nil {
		return v.failed(no)
	}
	if _, no := ask[none](v, post("/api/v1/connections/", v.vdc.Connection, "/backup-jobs/", j.ID).where("action", "run")); no != nil {
		return v.again(no.lost(v.back()))
	}
	return v.done(j.at(v), "The backup has started.", "It shows below in a moment. Large disks take a while.")
}

func askJobGone(v *visit) templ.Component {
	j, _, no := v.jobToChange("backup.job.delete")
	if no != nil {
		return v.failed(no)
	}
	v.title = "Delete " + j.name()
	return jobGonePage(v, j)
}

func deleteJob(v *visit) templ.Component {
	j, _, no := v.jobToChange("backup.job.delete")
	if no != nil {
		return v.failed(no)
	}
	if !v.named(j.name()) {
		return askJobGone(v)
	}
	if _, no := ask[none](v, del("/api/v1/connections/", v.vdc.Connection, "/backup-jobs/", j.ID)); no != nil {
		return v.again(no.lost(v.back()))
	}
	return v.done(v.area.address(), "The backup job "+j.name()+" is deleted.", "The backups that it made are still there.")
}

// backupsOn returns the backups of one machine on the server that a page is about.
func (v *visit) backupsOn(kind, machine string) (out []keptBackup, no *problem) {
	if !slices.ContainsFunc(v.vdc.Backups, func(p vault) bool { return p.Server == v.param("server") }) {
		return nil, v.gone()
	}
	if !v.mayOnServers("backup.view") {
		return nil, v.lacks("backup.view")
	}
	found, no := ask[data[shelf]](v, get("/api/v1/pbs/", v.param("server"), "/backups").where("search", machine, "type", kind, "pageSize", "5000"))
	for _, b := range found.Data.Backups {
		if b.Machine == machine && b.Kind == kind { // the route finds a part of a number too
			out = append(out, b)
		}
	}
	return out, no
}

func backupsOfOne(v *visit) templ.Component {
	var (
		all  []keptBackup
		no   *problem
		list []machine
	)
	atOnce(
		func() { all, no = v.backupsOn(v.param("kind"), v.param("number")) },
		func() { list, _, _ = v.list("vmids", v.param("number")) },
	)
	if no == nil && len(all) == 0 {
		no = v.gone()
	}
	if no != nil {
		return v.failed(no)
	}
	v.title = "Backups of " + all[0].name()
	// The machine can be gone. Another one with its number has another name.
	kind := map[string]string{"vm": "qemu", "ct": "lxc"}[v.param("kind")]
	list = slices.DeleteFunc(list, func(m machine) bool { return m.ID != v.param("number") || m.Kind != kind })
	return backupsOfOnePage(v, all, list)
}

// theBackup returns the backup that a page deletes, and how many others there are of
// the same machine.
func (v *visit) theBackup() (b keptBackup, others int, no *problem) {
	if !v.mayOnServers("backup.delete") {
		return b, 0, v.lacks("backup.delete")
	}
	parts := strings.Split(v.param("backup"), "/")
	if len(parts) < 4 {
		return b, 0, v.gone()
	}
	all, no := v.backupsOn(parts[len(parts)-3], parts[len(parts)-2])
	if no != nil {
		return b, 0, no
	}
	if i := slices.IndexFunc(all, func(one keptBackup) bool { return one.ID == v.param("backup") }); i >= 0 {
		return all[i], len(all) - 1, nil
	}
	return b, 0, v.gone()
}

func askBackupGone(v *visit) templ.Component {
	b, others, no := v.theBackup()
	if no != nil {
		return v.failed(no)
	}
	v.title = "Delete a backup"
	if b.Protected {
		return protectedPage(v, b)
	}
	return backupGonePage(v, b, others)
}

func deleteBackup(v *visit) templ.Component {
	b, others, no := v.theBackup()
	if no != nil {
		return v.failed(no)
	}
	if b.Protected || !v.named(b.name()) {
		return askBackupGone(v)
	}
	if _, no := ask[none](v, del("/api/v1/pbs/", v.param("server"), "/backups/", b.ID)); no != nil {
		return v.again(no.read([]reading{{like: regexp.MustCompile(`(?i)protected`), say: "This backup is protected.", do: "Whoever protected it has to change that first."}}).lost(v.back()))
	}
	to := v.area.address()
	if others > 0 {
		to = b.ofMachine(v, v.param("server"))
	}
	return v.done(to, "The backup is deleted.", "The Backup Server frees its space when it cleans up the next time.")
}
