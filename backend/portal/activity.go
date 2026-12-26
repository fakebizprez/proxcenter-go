package portal

import (
	"cmp"
	"encoding/json"
	"net/http"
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
	add(area{path: "activity", title: "Activity", menu: ofTenant, order: 40, needs: "connection.view", in: customers, pages: []page{
		{show: activity, asks: []string{"GET /api/v1/events", "GET /api/v1/events/archive"}},
		{at: "audit", show: auditLog, asks: []string{"GET /api/v1/audit", "GET /api/v1/audit/retention"}},
	}})
}

// pastTask is a piece of work of the cluster that has ended, or still runs.
type pastTask struct {
	ID      string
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

// goingOn is everything that runs. Unavailable has an entry for each cluster that did
// not answer.
type goingOn struct {
	Tasks []runningTask `json:"data"`
	Meta  struct{ Unavailable []struct{} }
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
	h := taskHistory{leftOut: v.live(), kind: v.oneOf("kind", taskKinds, ""), result: v.oneOf("result", results, ""), days: v.oneOf("days", spans, "7")}
	n, _ := strconv.Atoi(h.days)
	now := time.Now()
	past := get("/api/v1/events/archive").where("since", strconv.FormatInt(now.AddDate(0, 0, -n).Unix(), 10), "until", strconv.FormatInt(now.Unix(), 10),
		"q", v.query("q"), "page", strconv.Itoa(v.pageAsked()-1), "pageSize", "50", "status", h.result)
	if h.kind != "" {
		past = past.where("families", h.kind)
	}
	var (
		found     taskHistory
		live      goingOn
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
			live, noRunning = ask[goingOn](v, get("/api/v1/events").where("source", "tasks", "limit", "1"))
		},
	)
	if no := cmp.Or(h.no, noRunning); no != nil && no.status == http.StatusForbidden {
		return v.failed(no)
	}
	h.Tasks, h.Meta = found.Tasks, found.Meta
	live.Tasks = slices.DeleteFunc(live.Tasks, func(t runningTask) bool { return t.Ended != nil })
	if noRunning == nil && len(live.Meta.Unavailable) > 0 && len(live.Tasks) == 0 {
		noRunning = v.silent("What runs could not be read.")
	}
	return activityPage(v, live, noRunning, h)
}

// logged is a row of the audit log.
type logged struct {
	RowID   string    `json:"id"`
	Time    time.Time `json:"timestamp"`
	Email   string    `json:"user_email"`
	Token   string    `json:"api_token_name"`
	Account string    `json:"service_account_name"`
	Action  string
	Kind    string `json:"resource_type"`
	ID      string `json:"resource_id"`
	Name    string `json:"resource_name"`
	Status  string
	Error   string `json:"error_message"`
	IP      string `json:"ip_address"`
	Details string // JSON as text
}

// call is what a row says about the request behind it, when no route wrote a row of its
// own.
type call struct {
	Method, Route string
	Status        int  `json:"httpStatus"`
	Named         bool `json:"nameFromServer"`
	Params        struct{ VMID, ConnectionID string }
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
	"2fa_login_failed": "Wrong code of a second factor", "2fa_enrolled": "Set up a second factor", "2fa_disabled": "Switch off a second factor", "2fa_recovery_regenerated": "Make new recovery codes",
	"session_revoked_single": "End a session of somebody", "sessions_revoked": "End all sessions of somebody", "sessions_revoked_all": "End the sessions of everybody", "session_ended": "Session ended",
	"rbac_role_assigned": "Give a role", "rbac_role_revoked": "Take away a role", "rbac_assignment_updated": "Change a role of somebody", "rbac_role_created": "Make a role", "rbac_role_updated": "Change a role", "rbac_role_deleted": "Delete a role",
	"apitoken.create": "Make an API token", "apitoken.rotate": "Replace the secret of an API token", "apitoken.delete": "Delete an API token", "apitoken.write": "Change something with an API token", "apitoken.denied": "API token refused",
	"tenant.switch": "Enter the tenant", "tenant.add_user": "Add somebody to the tenant", "tenant.remove_user": "Take somebody out of the tenant", "tenant.update": "Change the tenant",
	"console.open": "Open a screen", "console.close": "Close a screen",
	"password_changed": "Change the own password", "password_reset.request": "Ask for a new password", "password_reset.mail": "Send a link for a new password", "password_reset.done": "Set a new password with a link",
	"invite.create": "Invite somebody", "invite.accept": "Accept an invitation", "invite.resend": "Send an invitation again", "invite.revoke": "Take back an invitation",
	"walls.update": "Change the walls of a machine", "apitoken.mcp": "Choose what AI agents may do with a token", "mcp.refused": "Refuse what an AI agent asked for",
}

var auditVerbs = map[string]string{
	"create": "Make", "update": "Change", "delete": "Delete", "start": "Start", "stop": "Switch off", "shutdown": "Shut down", "restart": "Restart", "reboot": "Restart", "reset": "Reset", "suspend": "Pause", "resume": "Go on with",
	"clone": "Copy", "migrate": "Move", "backup": "Back up", "restore": "Restore", "rollback": "Go back to", "run": "Run", "execute": "Run", "test": "Test", "export": "Export", "import": "Import", "read": "Read", "upload": "Upload", "renew": "Renew", "continue": "Go on with",
}

var auditThings = map[string]string{
	"vm": "a machine", "qemu": "a machine", "lxc": "a machine", "guest": "a machine", "snapshot": "a snapshot", "backup": "a backup", "backup_job": "a backup job", "vnet": "a network", "vdc": "a virtual datacenter", "tenant_network": "a network",
	"api_token": "an API token", "service_account": "a service account", "user": "somebody", "role": "a role", "rbac_role": "a role", "assignment": "a role of somebody", "tenant": "the tenant", "session": "a session", "image": "an image",
	"dns_zone": "a DNS zone", "dns_record": "a DNS record", "balancer": "a load balancer", "balancer_certificate": "a certificate", "vdc_budget": "a budget",
}

// firewallRule is a rule of a machine. Its row has the place of the rule for an id, which
// says nothing later, so the page shows the machine.
var firewallRule = regexp.MustCompile(`/firewall/vms(/[^/]+){4}/rules/[^/]+$`)

// auditCalls are requests whose row says something else than what happened: it has the
// method for the action, and when nothing was made, the thing that it would be in.
var auditCalls = []struct {
	method string
	route  *regexp.Regexp
	say    string
	in     bool // the row has the id of the place, and none of the thing itself
}{
	{"POST", regexp.MustCompile(`/vdcs/[^/]+/vnets$`), "Make a network", true},
	{"PUT", regexp.MustCompile(`/evpn-networks/[^/]+$`), "Choose where a network is", false},
	{"POST", regexp.MustCompile(`/backup-jobs$`), "Make a backup job", true},
	{"POST", regexp.MustCompile(`/backup-jobs/[^/]+$`), "Run a backup job", false},
	{"POST", regexp.MustCompile(`/firewall/vms(/[^/]+){4}$`), "Add a firewall rule", false},
	{"PUT", regexp.MustCompile(`/firewall/vms(/[^/]+){4}$`), "Change the firewall of a machine", false},
	{"PUT", firewallRule, "Change a firewall rule", false},
	{"DELETE", firewallRule, "Delete a firewall rule", false},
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

// subject is what a row was about. The server knows the name and the id. What only the
// request says is claimed, because whoever sends one can write anything there.
type subject struct{ name, id, claimed string }

// machineKey is the id of a machine in some rows, with its cluster and its host. People
// know neither.
var machineKey = regexp.MustCompile(`^([^:]+):(?:[^:]+:)?(?:qemu|lxc):(?:[^:]+:)?(\d+)$`)

func (l logged) subject(v *visit) (s subject) {
	c := l.call()
	s = subject{name: l.Name, id: l.ID}
	cluster, number := "", ""
	if m := machineKey.FindStringSubmatch(l.ID); m != nil {
		cluster, number = m[1], m[2]
	} else if strings.Contains(c.Route, "/firewall/vms/") {
		cluster, number = c.Params.ConnectionID, c.Params.VMID
	}
	if number != "" {
		s.id = number
		there := slices.DeleteFunc(slices.Clone(v.vdcs), func(d vdc) bool { return d.Connection != cluster })
		if len(there) == 1 && len(v.vdcs) > 1 { // of several, nobody knows here which one it is in
			s.id += " in " + there[0].Name
		}
	}
	for _, r := range auditCalls {
		if r.in && r.method == c.Method && r.route.MatchString(c.Route) && l.Kind != "vnet" {
			s.id = ""
		}
	}
	if strings.HasSuffix(s.name, "@service-account.invalid") {
		s.name = "A service account"
	}
	if parts := strings.Split(l.ID, "/"); l.Kind == "backup" && len(parts) > 3 {
		if at, err := strconv.ParseInt(parts[len(parts)-1], 10, 64); err == nil {
			s.name = keptBackup{Kind: parts[len(parts)-3], Machine: parts[len(parts)-2]}.number() + ", " + ui.Time(time.Unix(at, 0)).String()
		}
	}
	if s.name == "" {
		s.claimed = cmp.Or(c.Request.DisplayName, c.Request.Name, c.Request.Comment)
	} else if s.name == l.Name && c.Route != "" && !c.Named {
		s.name, s.claimed = "", l.Name // some rows take it out of the body
	}
	return s
}

// plain writes a name of the program as words.
func plain(name string) string {
	return strings.ToLower(strings.Join(strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '.' || r == '-' }), " "))
}

// ownRefusals are actions that write why they refused in words of ours, and no status.
var ownRefusals = []string{"login_failed", "invite.accept", "mcp.refused"}

// why is what a row says about a failure. A route that refuses says so in a sentence for
// people, and so do ownRefusals. Anything else can come from Proxmox.
func (l logged) why(v *visit) string {
	if status := l.call().Status; l.Error != "" && !fromProxmox.MatchString(l.Error) && (status >= 400 && status < 500 || status == 0 && slices.Contains(ownRefusals, l.Action)) {
		return sentence(l.Error)
	}
	return v.whyFailed(l.RowID, l.Error)
}

// The filters of the audit log.
var (
	auditKinds   = []ui.Option{{Value: "", Word: "Everything"}, {Value: "vms,containers", Word: "Machines"}, {Value: "sdn", Word: "Networks"}, {Value: "firewall", Word: "Firewall and walls"}, {Value: "backups", Word: "Backups"}, {Value: "auth", Word: "Signing in"}, {Value: "users", Word: "People"}, {Value: "security", Word: "Roles and safety"}, {Value: "api_tokens", Word: "Access keys"}, {Value: "settings", Word: "Settings"}}
	auditResults = []ui.Option{{Value: "", Word: "Any"}, {Value: "success", Word: "Done"}, {Value: "failure", Word: "Failed"}}
)

// auditRows is one page of the audit log, and what was looked for.
type auditRows struct {
	Rows []logged `json:"data"`
	Meta struct{ Total, Limit, Offset int }

	category, result, from, to string
	keeping                    *keeping // nil when nobody knows
}

// keeping is how long rows of the audit log stay.
type keeping struct {
	Deletes bool `json:"autoCleanup"`
	Days    int  `json:"retentionDays"`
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
		policy data[*keeping]
		no     *problem
	)
	atOnce(
		func() { found, no = ask[auditRows](v, q) },
		func() { policy, _ = ask[data[*keeping]](v, get("/api/v1/audit/retention")) },
	)
	if no != nil {
		return v.failed(no)
	}
	l.Rows, l.Meta, l.keeping = found.Rows, found.Meta, policy.Data
	return auditPage(v, l)
}
