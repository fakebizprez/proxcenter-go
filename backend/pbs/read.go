package pbs

import (
	"errors"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// read is a route that passes on what the server answers to one request.
type read struct {
	path string
	slow bool
	// second is asked when this version of the server does not have the first.
	second string
	// raw passes on an answer that is not a list.
	raw bool
	// needs is the right the token of the connection lacks when the server
	// refuses. The answer then says so.
	needs string
	// missing reports whether the server is too old for this. The answer is then
	// an empty list, and says why when tells is set.
	missing func(error) bool
	tells   bool
	// tape marks the routes where Node also takes a connection that is not there
	// for a server that is too old.
	tape bool
	// query makes the query from that of the caller.
	query func(*api.Call) (string, error)
	// shape makes the answer.
	shape func(any) any
}

const (
	node      = "/nodes/localhost"
	seesNode  = "Sys.Audit on /nodes/<node> (for the PBS API token)"
	seesAll   = "Sys.Audit on / (for the PBS API token)"
	seesNotes = "Sys.Audit on /"
	changes   = "Sys.Modify on /system (for the PBS API token)"
)

var (
	noTraffic = regexp.MustCompile(`(?i)\bPBS 404\b|not found`)
	noS3      = regexp.MustCompile(`\bPBS\s+(404|501)\b|(?i:not\s+implemented|no such)`)
)

func says(form *regexp.Regexp) func(error) bool {
	return func(err error) bool { return form.MatchString(err.Error()) }
}

var reads = map[string]read{
	"/access/acl":             {path: "/access/acl"},
	"/access/roles":           {path: "/access/roles"},
	"/access/users":           {path: "/access/users?include_tokens=1"},
	"/certificates":           {path: node + "/certificates/info", needs: seesNode},
	"/disks":                  {path: node + "/disks/list", slow: true, missing: notSupported},
	"/disks/directory":        {path: node + "/disks/directory", missing: notSupported},
	"/disks/zfs":              {path: node + "/disks/zfs", missing: notSupported},
	"/notes":                  {path: node + "/config", needs: seesNotes, shape: notes},
	"/notifications/matchers": {path: "/config/notifications/matchers"},
	"/notifications/targets":  {path: "/config/notifications/targets"},
	"/remotes":                {path: "/config/remote"},
	"/repositories":           {path: node + "/apt/repositories", raw: true},
	"/s3-endpoints":           {path: "/config/s3", missing: says(noS3), tells: true},
	"/services":               {path: node + "/services", shape: func(v any) any { return or(v, []any{}) }},
	"/subscription":           {path: node + "/subscription", raw: true},
	"/tape/changers":          {path: "/tape/changer", second: "/config/changer", missing: notSupported, tells: true, tape: true},
	"/tape/drives":            {path: "/tape/drive", second: "/config/tape-drive", missing: notSupported, tells: true, tape: true},
	"/tape/jobs":              {path: "/config/tape-backup-job", missing: notSupported, tells: true, tape: true},
	"/tape/media":             {path: "/tape/media/list", slow: true, missing: notSupported, tells: true, tape: true},
	"/tape/media-pools":       {path: "/config/media-pool", missing: notSupported, tells: true, tape: true},
	"/traffic-control":        {path: "/config/traffic-control", needs: seesAll, missing: says(noTraffic), tells: true},
	"/updates":                {path: node + "/apt/update"},
	"/updates/changelog":      {path: node + "/apt/changelog", needs: changes, query: changelogQuery, shape: changelog},
}

func (r read) answer(c *api.Call) error {
	query := ""
	if r.query != nil {
		err := c.Can("backup.view", on(c.Param("id")))
		if err == nil {
			query, err = r.query(c)
		}
		if err != nil {
			return err
		}
	}
	empty := row{"data": []any{}}
	if r.tells {
		empty["notSupported"] = true
	}
	s, err := open(c, "backup.view")
	if r.tape && errors.Is(err, proxmox.ErrNotFound) {
		return c.JSON(http.StatusOK, empty)
	}
	if err != nil {
		return err
	}
	v, ok, err := s.call(proxmox.Request{Path: r.path + query, Slow: r.slow})
	if err != nil && r.second != "" && r.missing(err) {
		v, ok, err = s.call(proxmox.Request{Path: r.second, Slow: r.slow})
	}
	if err != nil {
		var refused *proxmox.StatusError
		if errors.As(err, &refused) {
			if r.needs != "" && forbiddenForm.MatchString(err.Error()) {
				return forbidden(err, r.needs)
			}
			if r.missing != nil && r.missing(err) {
				return c.JSON(http.StatusOK, empty)
			}
		}
		return err
	}
	switch {
	case r.raw && !ok:
		return c.JSON(http.StatusOK, row{})
	case r.shape != nil:
		v = r.shape(v)
	case !r.raw:
		v = listOf(v)
	}
	return c.JSON(http.StatusOK, data{v})
}

// forbidden says which right the token of the connection lacks.
func forbidden(err error, needs string) error {
	return &api.Refusal{Status: http.StatusForbidden, Body: row{"error": err.Error(), "forbidden": true, "requiredPriv": needs}}
}

func notes(v any) any {
	config, _ := v.(row)
	text, _ := config["description"].(string)
	return row{"notes": text}
}

func changelog(v any) any {
	text, _ := v.(string)
	return row{"changelog": text}
}

func changelogQuery(c *api.Call) (string, error) {
	q := c.R.URL.Query()
	name, version := strings.TrimSpace(q.Get("name")), strings.TrimSpace(q.Get("version"))
	if name == "" {
		return "", api.Refuse(http.StatusBadRequest, "Missing 'name' query param")
	}
	if version == "" {
		return "", api.Refuse(http.StatusBadRequest, "Missing 'version' query param")
	}
	return "?name=" + proxmox.Escape(name) + "&version=" + proxmox.Escape(version), nil
}

func info(c *api.Call) error {
	s, err := open(c, "backup.view")
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{row{"baseUrl": s.conn.BaseURL}})
}

// notificationEndpoints lists the endpoints of every type that can be read.
func notificationEndpoints(c *api.Call) error {
	s, err := open(c, "backup.view")
	if err != nil {
		return err
	}
	kinds := []string{"smtp", "sendmail", "gotify", "webhook"}
	found := each(kinds, func(kind string) []row {
		rows, err := s.rows("/config/notifications/endpoints/"+kind, false)
		if err != nil {
			c.Log.Warn("cannot read notification endpoints", "connection", s.conn.ID, "type", kind, "error", err)
		}
		return rows
	})
	out := []row{}
	for i, rows := range found {
		for _, r := range rows {
			e := row{}
			for k, v := range r {
				e[k] = v
			}
			e["type"] = kinds[i]
			out = append(out, e)
		}
	}
	return c.JSON(http.StatusOK, data{out})
}

var leadingInteger = regexp.MustCompile(`^\s*([+-]?[0-9]+)`)

// integer reads the start of a text as parseInt does.
func integer(text string) (int64, bool) {
	m := leadingInteger.FindStringSubmatch(text)
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		n = math.MaxInt32 // far outside every limit
		if m[1][0] == '-' {
			n = -n
		}
	}
	return n, true
}

// bounded reads a number of a query and keeps it in bounds.
func bounded(text string, usual, least, most int64) int64 {
	n, ok := integer(text)
	if !ok {
		n = usual
	}
	return max(least, min(most, n))
}

// syslog reads the journal, or the log file of a server that has no journal.
func syslog(c *api.Call) error {
	s, err := open(c, "backup.view")
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	count := strconv.FormatInt(bounded(q.Get("lastentries"), 500, 1, 5000), 10)
	var span proxmox.Form
	for _, name := range []string{"since", "until"} {
		if n, ok := integer(q.Get(name)); ok {
			span.Add(name, strconv.FormatInt(n, 10))
		}
	}
	source, lines := "journal", []string{}
	v, err := s.get(node + "/journal?" + append(proxmox.Form{{"lastentries", count}}, span...).Encode())
	var refused *proxmox.StatusError
	switch {
	case err == nil:
		for _, line := range listOf(v) {
			text := loose.Text(line)
			if line == nil {
				text = "null" // String(null)
			}
			lines = append(lines, text)
		}
	case errors.As(err, &refused) && has404.MatchString(err.Error()):
		source = "syslog"
		rows, err := s.rows(node+"/syslog?"+append(proxmox.Form{{"start", "0"}, {"limit", count}}, span...).Encode(), false)
		if err != nil {
			return err
		}
		for _, r := range rows {
			lines = append(lines, loose.Text(r["t"]))
		}
	default:
		return err
	}
	if service := strings.ToLower(strings.TrimSpace(q.Get("service"))); service != "" {
		kept := []string{}
		for _, line := range lines {
			if strings.Contains(strings.ToLower(line), service) {
				kept = append(kept, line)
			}
		}
		lines = kept
	}
	return c.JSON(http.StatusOK, data{row{"lines": lines, "source": source}})
}

var has404 = regexp.MustCompile(`\b404\b`)

func tasks(c *api.Call) error {
	s, err := open(c, "backup.view")
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	form := proxmox.Form{
		{"limit", strconv.FormatInt(bounded(q.Get("limit"), 50, 1, 500), 10)},
		{"start", strconv.FormatInt(bounded(q.Get("start"), 0, 0, math.MaxInt64), 10)},
	}
	if !q.Has("running") || q.Get("running") == "1" {
		form.Add("running", "1")
	}
	if q.Get("errors") == "1" {
		form.Add("errors", "1")
	}
	for _, name := range []string{"userfilter", "typefilter", "since", "until"} {
		if v := q.Get(name); v != "" {
			form.Add(name, v)
		}
	}
	v, err := s.get(node + "/tasks?" + form.Encode())
	if err != nil {
		return err
	}
	list := listOf(v)
	return c.JSON(http.StatusOK, row{"data": list, "total": len(list)})
}

// taskLog shows what can be read of a task: Node takes a failure for an empty log.
func taskLog(c *api.Call) error {
	s, err := open(c, "backup.view")
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	path := node + "/tasks/" + proxmox.Escape(c.Param("upid"))
	log := path + "/log?start=" + strconv.FormatInt(bounded(q.Get("start"), 0, 0, math.MaxInt64), 10) + "&limit=" + strconv.FormatInt(bounded(q.Get("limit"), 500, 1, 5000), 10)
	found := each([]string{log, path + "/status"}, func(path string) any {
		v, err := s.get(path)
		if err != nil {
			c.Log.Warn("cannot read a task", "connection", s.conn.ID, "error", err)
		}
		return v
	})
	return c.JSON(http.StatusOK, data{row{"log": listOf(found[0]), "status": or(found[1], nil)}})
}
