package mcp

import (
	"net/http"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
)

// tool is one thing an agent can do: one entry of backend/apitoken, with what a
// model needs to use it. Each feature has a file of its own with its rows,
// tools_<feature>.go, which adds them from init. TestRows checks every row.
type tool struct {
	name    string
	entry   string // its id in backend/apitoken, which has the method, the path and the scopes
	about   string // for the model
	args    []arg
	fixed   map[string]any // parts of the path and fields that are always the same
	list    string         // where the list is in the answer, such as "data.vms"
	pages   string         // for a route that cuts its list itself, by page and pageSize: where it says how many entries there are
	drop    []string       // what to leave out of the answer, such as "data.clusters.nodes.guests"
	foreign bool           // the answer has text that others wrote
	plain   string         // why it has none, when it is not foreign
	new     bool           // it makes something
	noKey   string         // why the route of one that makes something takes no key, see docs/safe-retries.md

	// A tool that changes something has one of these two. asks is for what
	// deletes, stops, moves or takes something out of the network, and for what
	// lets others in. harmless says why the tool need not ask.
	asks     *asks
	harmless string

	apitoken.Entry // of entry
}

// asks is the question before a dangerous change.
type asks struct {
	look string   // the entry that reads the target, or "" for what is only being made
	with []string // the arguments that go into the query of look
	same []string // what of the target must be the same when the answer comes
	// says is the question. {data.name} is from the target and {args.name} an
	// argument. A target whose answer has no "data" has {target.name}.
	// {data.name|data.hostname} takes the first one there is, and {data.tags|none}
	// says none when there is nothing. {data.who|args.who} has the words of a target
	// that was read with the argument, for one that has only ids.
	says string
	// send are fields of the request that come from the target, such as the name
	// to type again, or what it was when it was read.
	send map[string]string
}

// arg is one argument.
type arg struct {
	name     string
	at       string // where the route takes it, when it has another name there: a part of the path, or a field such as "hardware.cores"
	about    string
	is       kind
	of       []arg    // the fields of an object
	only     []string // the values a text can have
	least    int64    // the least a number can be, when that is not 0
	onlyOn   string   // "qemu" or "lxc": it is for such a guest, and the route ignores it for others
	optional bool
	missing  string // what a question says when it is not given or empty
	secret   bool   // never shown again
}

type kind int

const (
	text kind = iota
	size      // a text such as 50G
	number
	yesNo
	flag    // yes or no, which the route takes as 1 or 0
	texts   // a list of texts
	object  // with the fields of
	objects // a list of them
	guest   // connection:type:node:number, which goes to the parts of the path
)

func (a arg) place() string {
	if a.at != "" {
		return a.at
	}
	return a.name
}

// aGuest is the argument that names a guest.
var aGuest = arg{name: "guest", is: guest, about: `The guest, as the "id" of list_guests: connection:type:node:number.`}

// aVDC is the argument that names a virtual datacenter.
var aVDC = arg{name: "vdc", at: "id", about: "The id of the virtual datacenter, from list_vdcs."}

// The arguments that ProxCenter adds itself.
const (
	argConfirm = "confirm"
	argOnce    = "request_id"
	argStart   = "start"
	argLimit   = "limit"
)

var tools []*tool

// add adds tools. Call it from init only.
func add(rows ...tool) {
	for i := range rows {
		r := &rows[i]
		r.Entry, _ = apitoken.EntryOf(r.entry)
		tools = append(tools, r)
	}
}

// Routes returns the entry behind each tool by the name of the tool. The server
// must have a route for all of them.
func Routes() map[string]apitoken.Entry {
	out := map[string]apitoken.Entry{}
	for _, t := range tools {
		out[t.name] = t.Entry
	}
	return out
}

func (t *tool) reads() bool { return t.Method == http.MethodGet }

// keyed reports whether the agent sends a key, so that the same call sent twice
// makes one thing.
func (t *tool) keyed() bool { return t.new && t.noKey == "" }

// inPath reports whether a name is a part of a path.
func inPath(path, name string) bool {
	return slices.Contains(strings.Split(path, "/"), "{"+name+"}")
}

// never are the entries without a tool, and why. A feature adds its own with
// without.
var never = map[string]string{}

// without says why entries have no tool. Call it from init only.
func without(why string, entries ...string) {
	for _, id := range entries {
		never[id] = why
	}
}

// known are all arguments a tool takes: its own, and those ProxCenter adds.
func (t *tool) known() []arg {
	args := slices.Clone(t.args)
	if t.list != "" {
		args = append(args,
			arg{name: argStart, is: number, optional: true, about: "Where to go on in the list: the \"next\" of the last answer."},
			arg{name: argLimit, is: number, optional: true, about: "How many entries to return, 50 when missing and at most 200."})
	}
	if t.keyed() {
		args = append(args, arg{name: argOnce, about: "A name you invent for this one thing, such as a UUID. After a lost answer or a confirmation, send the same call with the same one: it makes nothing twice. Take a new one only for a new thing."})
	}
	if !t.reads() {
		args = append(args, arg{name: argConfirm, optional: true, about: "Leave it out at first. If the answer is a question, show it to the person you work for, and send the same call again with the \"confirm\" of the question once they agree."})
	}
	return args
}

// schema describes the arguments as JSON Schema.
func (t *tool) schema() map[string]any { return fields(t.known()) }

func fields(args []arg) map[string]any {
	properties, required := map[string]any{}, []string{}
	for _, a := range args {
		properties[a.name] = a.schema()
		if !a.optional {
			required = append(required, a.name)
		}
	}
	return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
}

func (a arg) schema() map[string]any {
	s := map[string]any{"type": "string"}
	switch a.is {
	case size:
		s["pattern"] = sizeForm.String()
	case number:
		s["type"] = "integer"
	case yesNo, flag:
		s["type"] = "boolean"
	case texts:
		s["type"], s["items"] = "array", map[string]any{"type": "string"}
	case object:
		s = fields(a.of)
	case objects:
		s["type"], s["items"] = "array", fields(a.of)
	}
	if a.only != nil {
		s["enum"] = a.only
	}
	if a.least != 0 {
		s["minimum"] = a.least
	}
	s["description"] = a.about
	return s
}
