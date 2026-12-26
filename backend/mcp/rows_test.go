package mcp

import (
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
)

var (
	braces   = regexp.MustCompile(`\{([^{}]*)\}`)
	toolName = regexp.MustCompile(`^[a-z]+(_[a-z]+)+$`)
	// opening are fields that let somebody in, or put something in the open. Roles
	// can be given for a tag.
	opening = []string{"open", "ports", "listeners", "allowed", "sources", "outbound", "publicPool", "publicAddressId", "tags"}
)

func find(name string) *tool {
	if i := slices.IndexFunc(tools, func(t *tool) bool { return t.name == name }); i >= 0 {
		return tools[i]
	}
	return nil
}

// wrong returns what is wrong with a tool beside others.
func (t *tool) wrong(others []*tool) (found []string) {
	say := func(is bool, what string, a ...any) {
		if is {
			found = append(found, fmt.Sprintf(what, a...))
		}
	}
	say(!toolName.MatchString(t.name), "its name is not one")
	say(slices.ContainsFunc(others, func(o *tool) bool { return o != t && o.name == t.name }), "another tool has its name")
	say(!strings.HasSuffix(t.about, "."), "it does not say what it does")
	say(never[t.entry] != "", "its entry must not have a tool")
	e, ok := apitoken.EntryOf(t.entry)
	if !ok {
		return append(found, "there is no such entry")
	}
	reads := e.Method == http.MethodGet

	// Where the arguments go.
	places := map[string]bool{}
	fill := func(place string, optional bool) {
		say(places[place], "%s is filled twice", place)
		say(optional && inPath(e.Path, place), "%s may be missing", place)
		places[place] = true
	}
	names := map[string]arg{}
	for _, a := range t.args {
		say(names[a.name].name != "", "%s is there twice", a.name)
		say(slices.Contains([]string{argConfirm, argOnce, argStart, argLimit}, a.name), "%s belongs to every tool", a.name)
		names[a.name] = a
		found = append(found, a.wrong()...)
		if a.is == guest {
			say(e.Guest == apitoken.GuestParts{}, "its route takes no guest")
			for _, place := range e.Guest.Names() {
				fill(place, a.optional)
			}
			continue
		}
		fill(a.place(), a.optional)
		say(a.hides() && (inPath(e.Path, a.place()) || reads || e.Method == http.MethodDelete), "%s would be in an address", a.name)
	}
	for _, a := range t.args {
		say(a.onlyOn != "" && (names[aGuest.name].is != guest || kindNames[a.onlyOn] == ""), "%s is for a kind of guest that it does not know", a.name)
	}
	for place := range t.fixed {
		say(strings.Contains(place, "{"), "it has no fixed place %s", strings.Trim(place, "{}"))
		fill(place, false)
	}
	for _, part := range braces.FindAllStringSubmatch(e.Path, -1) {
		say(!places[part[1]], "nothing fills %s", part[0])
	}

	// What it does.
	say(reads && (t.asks != nil || t.harmless != "" || t.new), "it only reads, and asks or makes something")
	say(!reads && t.list != "", "it changes something and shows a list")
	say(t.pages != "" && t.list == "", "it has pages and no list")
	say(t.fixed["page"] != nil || t.fixed["pageSize"] != nil, "it always asks for the same part of a list")
	say(!reads && t.asks == nil && t.harmless == "", "it says neither how it asks nor why it need not")
	say(t.asks != nil && t.harmless != "", "it says both how it asks and why it need not")
	say(e.Method == http.MethodDelete && t.asks == nil, "it deletes and does not ask")
	say(!reads && t.asks == nil && slices.ContainsFunc(t.args, arg.opens), "it opens something and does not ask")
	say(t.new && e.Method != http.MethodPost, "it makes something and does not add")
	say(t.foreign == (t.plain != ""), "it does not say whether others wrote its answer")
	if t.asks == nil {
		return found
	}

	// How it asks.
	q := t.asks
	say(q.says == "", "its question is empty")
	target, said := false, map[string]bool{}
	for _, m := range braces.FindAllStringSubmatch(q.says, -1) {
		for i, part := range strings.Split(m[1], "|") {
			name, isArg := strings.CutPrefix(part, "args.")
			a, known := names[name]
			ofTarget := strings.HasPrefix(part, "data.") || strings.HasPrefix(part, "target.")
			target, said[name] = target || ofTarget, said[name] || isArg
			say(isArg && !known || !isArg && !ofTarget && i == 0, "its question has %s", m[0])
			say(isArg && a.secret, "its question shows the secret %s", name)
			// Only a target that was read with an argument can say it in other words.
			say(isArg && i > 0 && !slices.Contains(q.with, name), "its question can leave out %s", name)
		}
	}
	for _, a := range t.args {
		say(!a.secret && !inPath(e.Path, a.place()) && a.is != guest && !said[a.name], "its question does not name %s", a.name)
	}
	if q.look == "" {
		say(len(q.same)+len(q.with)+len(q.send) > 0, "it looks at nothing and compares it")
		say(target, "its question names what it did not look at")
		return found
	}
	look, ok := apitoken.EntryOf(q.look)
	if !ok {
		return append(found, "there is no entry to look with")
	}
	say(look.Method != http.MethodGet, "it looks with a change")
	say(len(e.Scopes) == 0 || len(look.Scopes) > 0 && slices.ContainsFunc(e.Scopes, func(s string) bool { return !slices.Contains(look.Scopes, s) }), "who may use it may not look")
	say(len(q.same) == 0, "it does not say what must stay the same")
	say(!target, "its question does not name the target")
	for _, name := range q.with {
		say(names[name].name == "", "it looks with %s", name)
		say(names[name].hides(), "%s would be in an address", name)
	}
	for place := range q.send {
		say(places[place], "%s is an argument and comes from the target too", place)
	}
	filled := places
	if names[aGuest.name].is == guest {
		filled = maps.Clone(places)
		for _, place := range look.Guest.Names() {
			filled[place] = true
		}
	}
	for _, part := range braces.FindAllStringSubmatch(look.Path, -1) {
		say(!filled[part[1]], "nothing fills %s to look", part[0])
	}
	return found
}

// wrong returns what is wrong with an argument.
func (a arg) wrong() (found []string) {
	has := a.is == object || a.is == objects
	if !strings.HasSuffix(a.about, ".") {
		found = append(found, a.name+" says nothing about itself")
	}
	if has && len(a.of) == 0 {
		found = append(found, a.name+" has no fields")
	}
	if a.least != 0 && a.is != number {
		found = append(found, a.name+" has a least value and is no number")
	}
	if !has && a.of != nil {
		found = append(found, a.name+" has fields and is no object")
	}
	for _, f := range a.of {
		found = append(found, f.wrong()...)
	}
	return found
}

// hides reports whether an argument is secret, or has a secret field.
func (a arg) hides() bool { return a.secret || slices.ContainsFunc(a.of, arg.hides) }

// opens reports whether an argument lets somebody in, or has a field that does.
func (a arg) opens() bool {
	return slices.ContainsFunc(strings.Split(a.place(), "."), func(part string) bool { return slices.Contains(opening, part) }) || slices.ContainsFunc(a.of, arg.opens)
}

// TestRows checks every tool, so a feature that adds one has nothing to write
// here. First each mistake is made once.
func TestRows(t *testing.T) {
	start := func() tool {
		return tool{name: "start_thing", entry: "vm-power", about: "Start a thing.", harmless: "it only runs again", plain: aTask,
			args: []arg{aGuest}, fixed: map[string]any{"action": "start"}}
	}
	remove := func() tool {
		return tool{name: "delete_thing", entry: "vm-snapshot-delete", about: "Delete a thing.", plain: aTask, args: []arg{aGuest, {name: "snapshot", at: "name", about: "Its name."}},
			asks: &asks{look: "vm-config-get", same: []string{"data.digest"}, says: `Delete "{args.snapshot}" of "{data.name|data.hostname}" ({args.guest}).`}}
	}
	add := func() tool {
		return tool{name: "make_thing", entry: "vm-clone", about: "Make a thing.", new: true, plain: aTask, args: []arg{aGuest, {name: "ports", about: "Which ports.", is: objects, of: []arg{{name: "port", about: "One.", is: number}}}},
			asks: &asks{says: "Make {args.guest} with {args.ports}."}}
	}
	for want, change := range map[string]func() tool{
		"":                               start,
		"its name is not one":            func() tool { r := start(); r.name = "startThing"; return r },
		"another tool has its name":      func() tool { r := start(); r.name = "list_guests"; return r },
		"there is no such entry":         func() tool { r := start(); r.entry = "nothing"; return r },
		"its entry must not have a tool": func() tool { r := start(); r.entry = "vm-restore"; r.fixed = nil; return r },
		"it does not say what it does":   func() tool { r := start(); r.about = ""; return r },
		"nothing fills {action}":         func() tool { r := start(); r.fixed = nil; return r },
		"nothing fills {vmid}":           func() tool { r := start(); r.args = nil; return r },
		"action is filled twice":         func() tool { r := start(); r.args = append(r.args, arg{name: "action", about: "X."}); return r },
		"action may be missing": func() tool {
			r := start()
			r.fixed = nil
			r.args = append(r.args, arg{name: "action", about: "X.", optional: true})
			return r
		},
		"it has no fixed place other":    func() tool { r := start(); r.fixed["{other}"] = "x"; return r },
		"note says nothing about itself": func() tool { r := start(); r.args = append(r.args, arg{name: "note"}); return r },
		"note is there twice": func() tool {
			r := start()
			r.args = append(r.args, arg{name: "note", about: "X."}, arg{name: "note", at: "b", about: "X."})
			return r
		},
		"confirm belongs to every tool": func() tool { r := start(); r.args = append(r.args, arg{name: "confirm", about: "X."}); return r },
		"note has fields and is no object": func() tool {
			r := start()
			r.args = append(r.args, arg{name: "note", about: "X.", of: []arg{{name: "a", about: "X."}}})
			return r
		},
		"note is for a kind of guest that it does not know": func() tool {
			r := start()
			r.args = append(r.args, arg{name: "note", about: "X.", onlyOn: "vm"})
			return r
		},
		"note has a least value and is no number": func() tool {
			r := start()
			r.args = append(r.args, arg{name: "note", about: "X.", least: 1})
			return r
		},
		"list has no fields": func() tool {
			r := start()
			r.args = append(r.args, arg{name: "list", about: "X.", is: objects})
			return r
		},
		"its route takes no guest": func() tool { r := start(); r.entry = "storage-list"; r.fixed = nil; r.harmless = ""; return r },
		"password would be in an address": func() tool {
			r := remove()
			r.args = append(r.args, arg{name: "password", about: "X.", secret: true})
			return r
		},
		"it says neither how it asks nor why it need not": func() tool { r := start(); r.harmless = ""; return r },
		"it says both how it asks and why it need not":    func() tool { r := remove(); r.harmless = "x"; return r },
		"it deletes and does not ask":                     func() tool { r := remove(); r.asks, r.harmless = nil, "x"; return r },
		"it opens something and does not ask":             func() tool { r := add(); r.asks, r.harmless = nil, "x"; return r },
		"it only reads, and asks or makes something":      func() tool { r := start(); r.entry, r.fixed, r.new = "vm-status", nil, true; return r },
		"it changes something and shows a list":           func() tool { r := start(); r.list = "data"; return r },
		"it has pages and no list":                        func() tool { r := start(); r.pages = "data.total"; return r },
		"it does not say whether others wrote its answer": func() tool { r := start(); r.plain = ""; return r },
		"it always asks for the same part of a list":      func() tool { r := start(); r.fixed["pageSize"] = "100000"; return r },
		"it makes something and does not add":             func() tool { r := remove(); r.new = true; return r },
		"there is no entry to look with":                  func() tool { r := remove(); r.asks.look = "nothing"; return r },
		"it looks with a change":                          func() tool { r := remove(); r.asks.look = "vm-delete"; return r },
		"who may use it may not look":                     func() tool { r := remove(); r.asks.look = "fw-vm-get"; return r },
		"nothing fills {upid} to look": func() tool {
			r := start()
			r.harmless, r.asks = "", &asks{look: "task-status", same: []string{"data"}, says: "{data.x}"}
			return r
		},
		"it does not say what must stay the same": func() tool { r := remove(); r.asks.same = nil; return r },
		"it looks at nothing and compares it":     func() tool { r := add(); r.asks.same = []string{"data.name"}; return r },
		"its question is empty":                   func() tool { r := remove(); r.asks.says = ""; return r },
		"its question does not name the target":   func() tool { r := remove(); r.asks.says = "Delete {args.snapshot}."; return r },
		"its question does not name snapshot":     func() tool { r := remove(); r.asks.says = "Delete {data.name}."; return r },
		"its question has {args.nothing}":         func() tool { r := remove(); r.asks.says += "{args.nothing}"; return r },
		"its question has {nothing}":              func() tool { r := remove(); r.asks.says += "{nothing}"; return r },
		"its question shows the secret password": func() tool {
			r := add()
			r.args = append(r.args, arg{name: "password", about: "X.", secret: true})
			r.asks.says += "{args.password}"
			return r
		},
		"its question can leave out snapshot": func() tool {
			r := remove()
			r.asks.says = `Delete {data.snapshot|args.snapshot} of "{data.name}".`
			return r
		},
		"its question names what it did not look at":        func() tool { r := add(); r.asks.says += "{data.name}"; return r },
		"it looks with nothing":                             func() tool { r := remove(); r.asks.with = []string{"nothing"}; return r },
		"name is an argument and comes from the target too": func() tool { r := remove(); r.asks.send = map[string]string{"name": "data.name"}; return r },
	} {
		r := change()
		got := r.wrong(tools)
		if want == "" && got != nil || want != "" && !slices.Contains(got, want) {
			t.Errorf("want %q, found %q", want, got)
		}
	}
	both := start()
	if both.foreign = true; !slices.Equal(both.wrong(tools), []string{"it does not say whether others wrote its answer"}) {
		t.Errorf("text of others, and a reason why there is none: %q", both.wrong(tools))
	}
	inside, secret := start(), remove()
	inside.args = append(inside.args, arg{name: "way", at: "outbound.way", about: "X."})
	if got := inside.wrong(tools); !slices.Equal(got, []string{"it opens something and does not ask"}) {
		t.Errorf("a field of an object that lets somebody in: %q", got)
	}
	secret.args = append(secret.args, arg{name: "key", about: "X.", is: object, of: []arg{{name: "a", about: "X.", secret: true}}})
	secret.asks.with, secret.asks.says = []string{"key"}, secret.asks.says+"{args.key}"
	if got := secret.wrong(tools); len(got) != 2 || got[0] != "key would be in an address" || got[1] != got[0] {
		t.Errorf("a secret in the query of a look: %q", got)
	}
	for name, r := range map[string]tool{"remove": remove(), "add": add()} {
		if got := r.wrong(tools); got != nil {
			t.Errorf("%s: %q", name, got)
		}
	}
	for _, r := range tools {
		if got := r.wrong(tools); got != nil {
			t.Errorf("%s: %q", r.name, got)
		}
	}
	if t.Failed() {
		return
	}

	// What reads and shows no text of others is rare, so each is named here.
	var plain []string
	for _, r := range tools {
		if r.reads() && !r.foreign {
			plain = append(plain, r.name)
		}
	}
	if want := []string{"get_free_guest_number"}; !slices.Equal(plain, want) {
		t.Errorf("%q show no text of others, want %q", plain, want)
	}
}

// TestEveryEntry goes through what an API token can call: each entry has a tool,
// or it is said why it has none.
func TestEveryEntry(t *testing.T) {
	with := map[string][]string{}
	for _, r := range tools {
		with[r.entry] = append(with[r.entry], r.name)
	}
	known := map[string]bool{}
	for e := range apitoken.AllEntries() {
		known[e.ID] = true
		if why, without := never[e.ID], len(with[e.ID]) == 0; without == (why == "") {
			t.Errorf("%s %s (%s) has the tools %q, and is without one because %q", e.Method, e.Path, e.ID, with[e.ID], why)
		}
	}
	for id := range maps.Keys(never) {
		if !known[id] {
			t.Errorf("%s needs no reason, because it is not there", id)
		}
	}
}

// TestSchema looks at what a model gets to see of the arguments.
func TestSchema(t *testing.T) {
	schema := func(name string) map[string]any {
		t.Helper()
		r := find(name)
		if r == nil {
			t.Fatalf("no tool %s", name)
		}
		return r.schema()
	}
	names := func(s map[string]any) string {
		return strings.Join(slices.Sorted(maps.Keys(s["properties"].(map[string]any))), " ")
	}
	guests := schema("list_guests")
	if got := names(guests); got != "connection limit start" || guests["additionalProperties"] != false || len(guests["required"].([]string)) != 0 {
		t.Errorf("list_guests: %s, %v", got, guests)
	}
	if got := schema("get_guest"); names(got) != "guest" || !slices.Equal(got["required"].([]string), []string{"guest"}) {
		t.Errorf("get_guest: %v", got)
	}
	if got := schema("clone_guest"); !strings.Contains(names(got), "confirm") || !slices.Contains(got["required"].([]string), "request_id") || slices.Contains(got["required"].([]string), "confirm") {
		t.Errorf("clone_guest: %v", got)
	}
	if ttl := schema("set_dns_record")["properties"].(map[string]any)["ttl"].(map[string]any); ttl["minimum"] != int64(1) || ttl["type"] != "integer" {
		t.Errorf("the TTL of a record: %v", ttl)
	}
	if got := schema("create_snapshot"); strings.Contains(names(got), "request_id") {
		t.Errorf("create_snapshot: %v", got)
	}
}
