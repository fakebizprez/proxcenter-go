package portal

import (
	"cmp"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// What runs comes from one route and what has ended from another: only the archive
// goes back further than the last few tasks of each host. Neither page names a host.
func init() {
	add(area{path: "activity", title: "Activity", menu: account, order: 40, needs: "connection.view", in: customers, pages: []page{
		{show: activity, asks: []string{"GET /api/v1/events", "GET /api/v1/events/archive"}},
		{at: "audit", show: auditLog, asks: []string{"GET /api/v1/audit", "GET /api/v1/audit/retention"}},
	}})
}

// pastTask is a piece of work of the cluster that has ended, or still runs.
type pastTask struct {
	Kind    string    `json:"type"`
	Number  string    `json:"vmid"`
	Name    string    `json:"guestName"`
	Machine string    `json:"guestType"`
	Cluster string    `json:"connectionId"`
	Result  string    `json:"statusClass"` // ok, warning, error or running
	Said    string    `json:"status"`
	Seconds int64     `json:"durationSec"`
	By      starter   `json:"initiatedBy"`
	Start   time.Time `json:"ts"`
}

// starter is who started a task.
type starter struct{ Email string }

// runningTask is one that has not ended.
type runningTask struct {
	Kind    string     `json:"type"`
	Number  string     `json:"entity"`
	Name    string     `json:"entityName"`
	Start   time.Time  `json:"ts"`
	Seconds int64      `json:"durationSec"`
	Ended   *time.Time `json:"endTs"`
	By      starter    `json:"initiatedBy"`
}

// taskNames says what a kind of task of Proxmox does. It is the same for machines and
// containers.
var taskNames = map[string]string{
	"start": "Start", "stop": "Switch off", "shutdown": "Shut down", "reboot": "Restart", "reset": "Reset", "suspend": "Pause", "pause": "Pause", "resume": "Go on after a pause",
	"create": "Make", "clone": "Copy", "restore": "Restore from a backup", "destroy": "Delete", "template": "Turn into a template", "config": "Change the settings", "resize": "Enlarge a disk",
	"move_volume": "Move a disk", "move": "Move a disk", "igrate": "Move to another host", "migrate": "Move to another host",
	"snapshot": "Make a snapshot", "delsnapshot": "Delete a snapshot", "rollback": "Go back to a snapshot",
	"dump": "Back up", "imgdel": "Delete a disk", "imgcopy": "Copy a disk", "download": "Download an image",
	"hastart": "Start", "hastop": "Shut down", "hamigrate": "Move to another host", "harelocate": "Move to another host",
	"vncproxy": "Open the screen", "spiceproxy": "Open the screen", "termproxy": "Open the screen",
}

// taskName returns the words for a kind of task, or the kind itself.
func taskName(kind string) string {
	for _, prefix := range []string{"", "qm", "vz"} {
		if below, ok := strings.CutPrefix(kind, prefix); ok && taskNames[below] != "" {
			return taskNames[below]
		}
	}
	return kind
}

// The filters of the history.
var (
	taskKinds = []ui.Option{{Value: "", Word: "Everything"}, {Value: "power", Word: "Starts and stops"}, {Value: "backup", Word: "Backups"}, {Value: "snapshot", Word: "Snapshots"}, {Value: "migration", Word: "Moves"}, {Value: "other", Word: "Everything else"}}
	results   = []ui.Option{{Value: "", Word: "Any"}, {Value: "ok", Word: "Done"}, {Value: "warning", Word: "With warnings"}, {Value: "error", Word: "Failed"}, {Value: "running", Word: "Runs"}}
	spans     = []ui.Option{{Value: "1", Word: "The last day"}, {Value: "7", Word: "The last 7 days"}, {Value: "30", Word: "The last 30 days"}, {Value: "365", Word: "The last year"}}
)

// oneOf returns the value of a filter when it is one of its options, and the usual one
// otherwise.
func (v *visit) oneOf(name string, options []ui.Option, usual string) string {
	if got := v.query(name); slices.ContainsFunc(options, func(o ui.Option) bool { return o.Value == got }) && got != "" {
		return got
	}
	return usual
}

// pageAsked is the number of the page of a list, from 1.
func (v *visit) pageAsked() int {
	n, _ := strconv.Atoi(v.query("page"))
	return min(max(n, 1), 1_000_000)
}

// taskHistory is one page of what has ended, and what was looked for.
type taskHistory struct {
	Tasks []pastTask `json:"data"`
	Meta  struct {
		Total, Page, PageSize int
		Truncated             bool
		Unavailable           []struct{}
	}

	kind, result, days string
	no                 *problem
	leftOut            bool // the page is only read for what runs
}

func activity(v *visit) templ.Component {
	h := taskHistory{leftOut: v.r.Header.Get("X-Portal-Live") != "", kind: v.oneOf("kind", taskKinds, ""), result: v.oneOf("result", results, ""), days: v.oneOf("days", spans, "7")}
	n, _ := strconv.Atoi(h.days)
	now := time.Now()
	past := get("/api/v1/events/archive").where("since", strconv.FormatInt(now.AddDate(0, 0, -n).Unix(), 10), "until", strconv.FormatInt(now.Unix(), 10),
		"q", v.query("q"), "page", strconv.Itoa(v.pageAsked()-1), "pageSize", "50", "status", h.result)
	if h.kind != "" {
		past = past.where("families", h.kind)
	}
	var (
		found     taskHistory
		live      data[[]runningTask]
		noRunning *problem
	)
	atOnce(
		func() {
			if !h.leftOut {
				found, h.no = ask[taskHistory](v, past)
			}
		},
		// However few it is asked for, this route returns everything that runs. The one
		// that lists only that does not know the names of the machines.
		func() {
			live, noRunning = ask[data[[]runningTask]](v, get("/api/v1/events").where("source", "tasks", "limit", "1"))
		},
	)
	if no := firstOf(h.no, noRunning); no != nil && no.status == http.StatusForbidden {
		return v.failed(no)
	}
	h.Tasks, h.Meta = found.Tasks, found.Meta
	return activityPage(v, slices.DeleteFunc(live.Data, func(t runningTask) bool { return t.Ended != nil }), noRunning, h)
}

// logged is a row of the audit log.
type logged struct {
	Time     time.Time `json:"timestamp"`
	Email    string    `json:"user_email"`
	Token    string    `json:"api_token_name"`
	Account  string    `json:"service_account_name"`
	Action   string
	Kind     string `json:"resource_type"`
	ID       string `json:"resource_id"`
	Name     string `json:"resource_name"`
	Status   string
	Error    string `json:"error_message"`
	IP       string `json:"ip_address"`
	Category string
	Details  string // JSON as text
}

// call is what a row says about the request behind it, when no route wrote a row of its
// own.
type call struct {
	Method, Route string
	Query         struct{ Name string }
	Request       struct{ Name, DisplayName, Comment string }
	Role          string `json:"role_name"`
}

func (l logged) call() (c call) {
	_ = json.Unmarshal([]byte(l.Details), &c) // what does not fit stays empty
	return c
}

// who is the person or the program behind a row.
func (l logged) who() (name, with string) {
	switch {
	case l.Account != "":
		return l.Account, "Service account"
	case l.Email != "" && l.Token != "":
		return l.Email, "with the token " + l.Token
	case l.Email != "":
		return l.Email, ""
	case l.Token != "":
		return l.Token, "API token"
	}
	return "The server", ""
}

// Actions that say everything alone.
var auditActions = map[string]string{
	"login": "Sign in", "login_failed": "Sign-in refused", "login_locked": "Locked after wrong passwords", "login_unlocked": "Unlocked again", "logout": "Sign out",
	"2fa_login_failed": "Wrong code of a second factor", "2fa_disabled": "Switch off a second factor", "2fa_recovery_regenerated": "Make new recovery codes",
	"session_revoked_single": "End a session", "sessions_revoked": "End other sessions", "sessions_revoked_all": "End all sessions", "session_ended": "Session ended",
	"rbac_role_assigned": "Give a role", "rbac_role_revoked": "Take away a role", "rbac_assignment_updated": "Change a role of somebody", "rbac_role_created": "Make a role", "rbac_role_updated": "Change a role", "rbac_role_deleted": "Delete a role",
	"apitoken.create": "Make an API token", "apitoken.rotate": "Replace the secret of an API token", "apitoken.delete": "Delete an API token", "apitoken.write": "Change something with an API token", "apitoken.denied": "API token refused",
	"tenant.switch": "Enter the tenant", "tenant.add_user": "Add somebody to the tenant", "tenant.remove_user": "Take somebody out of the tenant", "tenant.update": "Change the tenant",
	"console.open": "Open a screen", "console.close": "Close a screen",
}

var auditVerbs = map[string]string{
	"create": "Make", "update": "Change", "delete": "Delete", "start": "Start", "stop": "Switch off", "shutdown": "Shut down", "restart": "Restart", "reboot": "Restart", "reset": "Reset", "suspend": "Pause", "resume": "Go on with",
	"clone": "Copy", "migrate": "Move", "backup": "Back up", "restore": "Restore", "rollback": "Go back to", "run": "Run", "execute": "Run", "test": "Test", "export": "Export", "import": "Import", "read": "Read", "upload": "Upload",
}

var auditThings = map[string]string{
	"vm": "a machine", "qemu": "a machine", "lxc": "a machine", "guest": "a machine", "snapshot": "a snapshot", "backup": "a backup", "backup_job": "a backup job", "vnet": "a network", "vdc": "a virtual datacenter", "tenant_network": "a network",
	"api_token": "an API token", "service_account": "a service account", "user": "somebody", "role": "a role", "rbac_role": "a role", "assignment": "a role of somebody", "tenant": "the tenant", "session": "a session", "image": "an image",
}

// auditCalls are requests whose row says something else than what happened: it has the
// method for the action, and for something new the thing that it is in.
var auditCalls = []struct {
	method string
	route  *regexp.Regexp
	say    string
}{
	{"POST", regexp.MustCompile(`/vdcs/[^/]+/vnets$`), "Make a network"},
	{"PUT", regexp.MustCompile(`/evpn-networks/[^/]+$`), "Choose where a network is"},
	{"POST", regexp.MustCompile(`/backup-jobs/[^/]+$`), "Run a backup job"},
}

// what says what somebody did, as well as the row tells.
func (l logged) what() string {
	c := l.call()
	for _, r := range auditCalls {
		if r.method == c.Method && r.route.MatchString(c.Route) {
			return r.say
		}
	}
	if c.Role != "" && (l.Action == "rbac_role_assigned" || l.Action == "rbac_role_revoked") {
		return map[string]string{"rbac_role_assigned": "Give the role ", "rbac_role_revoked": "Take away the role "}[l.Action] + c.Role
	}
	if words := auditActions[l.Action]; words != "" {
		return words
	}
	thing := auditThings[l.Kind]
	if thing == "" && l.Kind != "" {
		thing = plain(l.Kind)
	}
	if verb := auditVerbs[l.Action]; verb != "" && thing != "" {
		return verb + " " + thing
	}
	words := []rune(plain(l.Action))
	if len(words) > 0 {
		words[0] = unicode.ToUpper(words[0])
	}
	return string(words)
}

// which is the thing it was done to, by the best name that the row has.
func (l logged) which() string {
	c := l.call()
	name := cmp.Or(l.Name, c.Query.Name, c.Request.DisplayName, c.Request.Name, c.Request.Comment)
	switch {
	case strings.HasSuffix(name, "@service-account.invalid"):
		return "A service account"
	case name != "":
		return name
	case l.Kind == "backup":
		if parts := strings.Split(l.ID, "/"); len(parts) > 3 {
			if at, err := strconv.ParseInt(parts[len(parts)-1], 10, 64); err == nil {
				return keptBackup{Kind: parts[len(parts)-3], Machine: parts[len(parts)-2]}.number() + ", " + ui.Time(time.Unix(at, 0)).String()
			}
		}
	case l.Action == "create" && c.Route != "" && !strings.HasSuffix(c.Route, "/"+url.PathEscape(l.ID)):
		return "" // the id is that of the thing it is in
	}
	return l.ID
}

// called adds a name to a request that has only an id. The route has no use for it, but
// the audit log keeps it, so that people can read later what the request was about.
func (q question) called(name string) question { return q.where("name", name) }

// plain writes a name of the program as words.
func plain(name string) string {
	return strings.ToLower(strings.Join(strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '.' || r == '-' }), " "))
}

// The filters of the audit log.
var (
	auditKinds   = []ui.Option{{Value: "", Word: "Everything"}, {Value: "vms", Word: "Machines"}, {Value: "sdn", Word: "Networks"}, {Value: "backups", Word: "Backups"}, {Value: "auth", Word: "Signing in"}, {Value: "users", Word: "People"}, {Value: "security", Word: "Roles and safety"}, {Value: "api_tokens", Word: "Access keys"}, {Value: "settings", Word: "Settings"}}
	auditResults = []ui.Option{{Value: "", Word: "Any"}, {Value: "success", Word: "Done"}, {Value: "failure", Word: "Failed"}}
)

// auditRows is one page of the audit log, and what was looked for.
type auditRows struct {
	Rows []logged `json:"data"`
	Meta struct{ Total, Limit, Offset int }

	category, result, from, to string
	kept                       int // days, 0 when nobody knows
}

// dayAsked returns a day of a filter, or nothing when it is none.
func (v *visit) dayAsked(name string) string {
	if _, err := time.Parse(time.DateOnly, v.query(name)); err != nil {
		return ""
	}
	return v.query(name)
}

const auditPerPage = 50

func auditLog(v *visit) templ.Component {
	v.title = "Audit log"
	l := auditRows{category: v.oneOf("category", auditKinds, ""), result: v.oneOf("result", auditResults, ""), from: v.dayAsked("from"), to: v.dayAsked("to")}
	q := get("/api/v1/audit").where("limit", strconv.Itoa(auditPerPage), "offset", strconv.Itoa((v.pageAsked()-1)*auditPerPage), "category", l.category, "status", l.result, "search", v.query("q"))
	if l.from != "" {
		q = q.where("startDate", l.from)
	}
	if l.to != "" {
		q = q.where("endDate", l.to+"T23:59:59.999Z")
	}
	var (
		found  auditRows
		policy data[struct {
			Days int `json:"retentionDays"`
		}]
		no *problem
	)
	atOnce(
		func() { found, no = ask[auditRows](v, q) },
		func() {
			policy, _ = ask[data[struct {
				Days int `json:"retentionDays"`
			}]](v, get("/api/v1/audit/retention"))
		},
	)
	if no != nil {
		return v.failed(no)
	}
	l.Rows, l.Meta, l.kept = found.Rows, found.Meta, policy.Data.Days
	return auditPage(v, l)
}
