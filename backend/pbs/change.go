package pbs

import (
	"errors"
	"math"
	"net/http"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// body reads the body of a request. As in Node, one that is not JSON counts as
// empty, and null as something without fields.
func body(c *api.Call) loose.Object {
	o, _ := loose.ReadOr(c.R.Body)
	return o
}

// writeNotes answers PUT notes.
func writeNotes(c *api.Call) error {
	if err := c.Can("node.manage", on(c.Param("id"))); err != nil {
		return err
	}
	text, ok := body(c)["notes"].(string)
	if !ok {
		return api.Refuse(http.StatusBadRequest, "Invalid body: 'notes' must be a string")
	}
	s, err := open(c, "node.manage")
	if err != nil {
		return err
	}
	_, _, err = s.call(proxmox.Request{Method: http.MethodPut, Path: node + "/config", Body: row{"description": text}})
	if err != nil {
		if forbiddenForm.MatchString(err.Error()) {
			return forbidden(err, "Sys.Modify on /")
		}
		return err
	}
	return c.JSON(http.StatusOK, data{row{"ok": true}})
}

// changeRepository turns a package repository on or off, or adds one.
func changeRepository(c *api.Call) error {
	if err := c.Can("node.manage", on(c.Param("id"))); err != nil {
		return err
	}
	b := body(c)
	op := b["op"]
	if op != "toggle" && op != "add" {
		return api.Refuse(http.StatusBadRequest, "Invalid body: 'op' must be 'toggle' or 'add'")
	}
	s, err := open(c, "node.manage")
	if err != nil {
		return err
	}
	// The server changes a repository on POST and adds one on PUT.
	r := proxmox.Request{Method: http.MethodPost, Path: node + "/apt/repositories"}
	send := row{}
	if op == "toggle" {
		if b.String("path") == "" {
			return api.Refuse(http.StatusBadRequest, "Invalid body: 'path' must be a non-empty string")
		}
		if n, ok := b["index"].(float64); !ok || n < 0 {
			return api.Refuse(http.StatusBadRequest, "Invalid body: 'index' must be a non-negative number")
		}
		if _, ok := b["enabled"].(bool); !ok {
			return api.Refuse(http.StatusBadRequest, "Invalid body: 'enabled' must be a boolean")
		}
		send["path"], send["index"], send["enabled"] = b["path"], b["index"], b["enabled"]
	} else {
		if b.String("handle") == "" {
			return api.Refuse(http.StatusBadRequest, "Invalid body: 'handle' must be a non-empty string")
		}
		r.Method, send["handle"] = http.MethodPut, b["handle"]
	}
	if digest := b.String("digest"); digest != "" {
		send["digest"] = digest
	}
	r.Body = send
	if _, _, err := s.call(r); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{row{"ok": true}})
}

// started answers with the task that a change began.
func started(c *api.Call, s server, r proxmox.Request) error {
	v, ok, err := s.call(r)
	if err != nil {
		return err
	}
	out := row{}
	if ok {
		out["upid"] = v
	}
	return c.JSON(http.StatusOK, data{out})
}

func refreshPackages(c *api.Call) error {
	s, err := open(c, "node.manage")
	if err != nil {
		return err
	}
	return started(c, s, proxmox.Request{Method: http.MethodPost, Path: node + "/apt/update", Body: row{"notify": false, "quiet": true}})
}

var actions = []string{"start", "stop", "restart", "reload"}

func controlService(c *api.Call) error {
	service, action := c.Param("service"), c.Param("action")
	if strings.TrimSpace(service) == "" {
		return api.Refuse(http.StatusBadRequest, "Invalid service name")
	}
	if !slices.Contains(actions, action) {
		return api.Refuse(http.StatusBadRequest, "Invalid action. Allowed: "+strings.Join(actions, ", "))
	}
	s, err := open(c, "node.manage")
	if err != nil {
		return err
	}
	if err := checkName("service name", service); err != nil {
		return err
	}
	return started(c, s, proxmox.Request{Method: http.MethodPost, Path: node + "/services/" + proxmox.Escape(service) + "/" + action})
}

// jobKind is one kind of job of a Backup Server.
type jobKind struct {
	label string // starts the messages
	path  string // of its settings, "" when it has none
	run   func(id string) proxmox.Request
	begun string
	// needs are the fields a new job must have, with what to say without them.
	needs [][2]string
	// fields are the other settings.
	fields []field
}

// field is a setting of a job: its name in a request and on the server.
type field struct {
	from, to string
	kind     fieldKind
	// kept says that the server cannot do without it, so an empty value changes
	// nothing.
	kept bool
	// quiet leaves the field out of a new job unless JavaScript takes it for true.
	quiet bool
	// changeOnly is for a setting a new job cannot have.
	changeOnly bool
}

type fieldKind int

const (
	plain    fieldKind = iota // sent as it is
	flag                      // a boolean
	count                     // a number
	positive                  // a number, where zero stands for none
)

var shared = []field{{from: "ns", to: "ns"}, {from: "comment", to: "comment"}, {from: "maxDepth", to: "max-depth", kind: count}}

func path(format string) func(string) proxmox.Request {
	before, after, _ := strings.Cut(format, "{}")
	return func(id string) proxmox.Request {
		return proxmox.Request{Method: http.MethodPost, Path: before + proxmox.Escape(id) + after}
	}
}

var jobKinds = map[string]jobKind{
	"sync": {label: "Sync job", path: "/config/sync", run: path("/admin/sync/{}/run"), begun: "Sync job started",
		needs: [][2]string{{"id", "Job ID is required"}, {"store", "Datastore is required"}, {"remote", "Remote is required"}, {"remoteStore", "Remote datastore is required"}},
		fields: append([]field{{from: "store", to: "store", kept: true}, {from: "remote", to: "remote", kept: true}, {from: "remoteStore", to: "remote-store", kept: true},
			{from: "remoteNs", to: "remote-ns"}, {from: "schedule", to: "schedule"}, {from: "removeVanished", to: "remove-vanished", kind: flag}, {from: "disable", to: "disable", kind: flag, changeOnly: true}}, shared...)},
	"verify": {label: "Verify job", path: "/config/verify", run: path("/admin/verify/{}/run"), begun: "Verify job started",
		needs: [][2]string{{"id", "Job ID is required"}, {"store", "Datastore is required"}},
		fields: append([]field{{from: "store", to: "store", kept: true}, {from: "schedule", to: "schedule"}, {from: "ignoreVerified", to: "ignore-verified", kind: flag},
			{from: "outdatedAfter", to: "outdated-after", kind: count, quiet: true}, {from: "disable", to: "disable", kind: flag, changeOnly: true}}, shared...)},
	"prune": {label: "Prune job", path: "/config/prune",
		needs: [][2]string{{"id", "Job ID is required"}, {"store", "Datastore is required"}, {"schedule", "Schedule is required"}},
		fields: slices.Concat([]field{{from: "store", to: "store", kept: true}, {from: "schedule", to: "schedule", kept: true}, {from: "disable", to: "disable", kind: flag}}, shared, []field{
			{from: "keepLast", to: "keep-last", kind: positive}, {from: "keepHourly", to: "keep-hourly", kind: positive}, {from: "keepDaily", to: "keep-daily", kind: positive},
			{from: "keepWeekly", to: "keep-weekly", kind: positive}, {from: "keepMonthly", to: "keep-monthly", kind: positive}, {from: "keepYearly", to: "keep-yearly", kind: positive}})},
	"tape": {label: "Tape backup job", path: "/config/tape-backup-job", begun: "Tape backup job started",
		run: func(id string) proxmox.Request {
			return proxmox.Request{Method: http.MethodPost, Path: "/tape/backup", Body: row{"id": id}}
		},
		needs: [][2]string{{"id", "Job ID is required"}, {"store", "Datastore is required"}, {"pool", "Media Pool is required"}, {"drive", "Drive is required"}},
		fields: append([]field{{from: "store", to: "store", kept: true}, {from: "pool", to: "pool", kept: true}, {from: "drive", to: "drive", kept: true}, {from: "schedule", to: "schedule"}, {from: "notifyUser", to: "notify-user"},
			{from: "ejectMedia", to: "eject-media", kind: flag, quiet: true}, {from: "exportMediaSet", to: "export-media-set", kind: flag, quiet: true}, {from: "latestOnly", to: "latest-only", kind: flag, quiet: true}}, shared...)},
	// The id of a garbage collection is "gc-" and its datastore.
	"gc": {begun: "Garbage collection started", run: func(id string) proxmox.Request { return path("/admin/datastore/{}/gc")(strings.TrimPrefix(id, "gc-")) }},
}

// value converts a value for the server. A nil result means none: what is not a
// number becomes null, as in JSON.stringify.
func (f field) value(v any) any {
	switch f.kind {
	case flag:
		return loose.Truthy(v)
	case count, positive:
		if v == nil {
			return 0.0
		}
		n, ok := loose.Numeric(v)
		if !ok || math.IsInf(n, 0) {
			return nil
		}
		return n
	}
	return v
}

// settings makes the body for a new job.
func (j jobKind) settings(b loose.Object) (row, error) {
	for _, need := range j.needs {
		if !loose.Truthy(b[need[0]]) {
			return nil, api.Refuse(http.StatusBadRequest, need[1])
		}
	}
	out := row{"id": b["id"]}
	for _, f := range j.fields {
		v, there := b[f.from]
		if f.changeOnly || !there || (f.kind == plain || f.quiet) && !loose.Truthy(v) {
			continue
		}
		sent := f.value(v)
		if n, _ := sent.(float64); f.kind == positive && !(n > 0) {
			continue
		}
		out[f.to] = sent
	}
	return out, nil
}

// changed makes the body for a change. An empty value takes the setting away,
// which the server wants as a name in "delete".
func (j jobKind) changed(b loose.Object) row {
	out, gone := row{}, []string{}
	for _, f := range j.fields {
		v, there := b[f.from]
		if j.label == "Prune job" && f.from == "store" && !loose.Truthy(v) {
			v, there = b["datastore"], b.Has("datastore")
		}
		if !there || f.kept && !loose.Truthy(v) {
			continue
		}
		if f.kind != flag && (v == nil || v == "") {
			gone = append(gone, f.to)
			continue
		}
		sent := f.value(v)
		if f.kind == positive {
			if n, _ := sent.(float64); !(n > 0) {
				gone = append(gone, f.to)
				continue
			}
		}
		out[f.to] = sent
	}
	if len(gone) > 0 {
		out["delete"] = gone
	}
	return out
}

// noServer is the answer for a server that is not there or not the tenant's.
func noServer(err error) error {
	if errors.Is(err, proxmox.ErrNotFound) {
		return api.Refuse(http.StatusNotFound, "PBS connection not found")
	}
	return err
}

// send sends a change of a job and answers with a message.
func (j jobKind) send(c *api.Call, s server, r proxmox.Request, done string) error {
	v, ok, err := s.call(r)
	if err != nil {
		return err
	}
	out := row{"message": done}
	if ok && r.Method != http.MethodDelete {
		out["data"] = v
	}
	return c.JSON(http.StatusOK, out)
}

func (j jobKind) add(c *api.Call) error {
	s, err := open(c, "backup.job.create")
	if err != nil {
		return noServer(err)
	}
	b, err := loose.Read(c.R.Body)
	if err != nil {
		return err
	}
	settings, err := j.settings(b)
	if err != nil {
		return err
	}
	return j.send(c, s, proxmox.Request{Method: http.MethodPost, Path: j.path, Body: settings}, j.label+" created successfully")
}

// one returns the server and the address of the job a request names.
func (j jobKind) one(c *api.Call, permission string) (server, string, error) {
	s, err := open(c, permission)
	if err != nil {
		return s, "", noServer(err)
	}
	id := c.Param("jobId")
	return s, j.path + "/" + proxmox.Escape(id), checkName("job ID", id)
}

func (j jobKind) change(c *api.Call) error {
	s, path, err := j.one(c, "backup.job.edit")
	if err != nil {
		return err
	}
	b, err := loose.Read(c.R.Body)
	if err != nil {
		return err
	}
	return j.send(c, s, proxmox.Request{Method: http.MethodPut, Path: path, Body: j.changed(b)}, j.label+" updated successfully")
}

func (j jobKind) remove(c *api.Call) error {
	s, path, err := j.one(c, "backup.job.delete")
	if err != nil {
		return err
	}
	return j.send(c, s, proxmox.Request{Method: http.MethodDelete, Path: path}, j.label+" deleted successfully")
}

func (j jobKind) start(c *api.Call) error {
	s, err := open(c, "backup.job.run")
	if err != nil {
		return err
	}
	if err := checkName("job ID", c.Param("jobId")); err != nil {
		return err
	}
	return j.send(c, s, j.run(c.Param("jobId")), j.begun)
}
