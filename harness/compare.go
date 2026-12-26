package harness

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Step is one request, sent the same way to every side.
//
// {{name}} in a path, form, header or JSON body is replaced by a value a former
// step saved, or by one of the values Prepare sets.
type Step struct {
	Name   string
	As     string // whose cookies to use, "" for a visitor
	Method string
	Path   string
	JSON   any
	Raw    string // a body sent as it is
	Form   map[string]string
	Header map[string]string
	Save   map[string]string // variable name to path in the answer, such as "data.0.id"
	Before func(testing.TB, *Side)
	// NoDatabase cuts the server off from its database during the request.
	NoDatabase bool
	// Wait runs after the answer, for work that goes on in the background. What
	// that work does until Wait returns belongs to this step.
	Wait   func(testing.TB, *Side)
	Status int // what Node answers, so a scenario cannot fail unnoticed

	// Intended explains differences we want between Node and Go, by the place
	// they appear, such as "status". One that no longer appears is an error.
	Intended map[string]string
	// Rewrites explain differences we want inside a list of commands or calls,
	// and leave the rest of it compared. One that changes nothing in a whole
	// scenario is an error.
	Rewrites []*Rewrite
}

// Split stands in With where one command becomes two.
const Split = "\x00"

// Rewrite is an intended difference in the commands to a node, in the calls to a
// stand-in that a scenario added, or in another list. It is applied to both
// sides.
type Rewrite struct {
	// "ssh", the name of the stand-in, or a path of names such as
	// "database.migration_jobs.added.logs", which goes through lists.
	Place string
	Match *regexp.Regexp
	// What becomes of a command that matches: the part is replaced, the whole
	// command left out, or all but the first of the same commands.
	With       string
	Drop, Once bool
	// More says that Go makes each of these calls that Node made, and others beside
	// them, which are left out. Place is then the name of a stand-in.
	More bool
	Why  string

	used bool
}

func (r *Rewrite) apply(v any, place string) {
	name, rest, deeper := strings.Cut(place, ".")
	switch v := v.(type) {
	case list:
		for _, one := range v {
			r.apply(one, place)
		}
	case obj:
		if deeper {
			r.apply(v[name], rest)
		} else if l, ok := v[name].(list); ok || r.Place == name {
			v[name] = r.rewrite(l)
		}
	}
}

// beyond leaves the calls out of got that match and that want does not have.
func (r *Rewrite) beyond(want, got obj) {
	made, _ := want[r.Place].(list)
	calls, _ := got[r.Place].(list)
	left := map[string]int{}
	for _, c := range made {
		left[encode(c)]++
	}
	out := calls[:0:0]
	for _, c := range calls {
		text := encode(c)
		if left[text] > 0 {
			left[text]--
		} else if r.Match.MatchString(text) {
			r.used = true
			continue
		}
		out = append(out, c)
	}
	got[r.Place] = out
}

func (r *Rewrite) rewrite(commands list) list {
	out := commands[:0:0] // an empty list stays one, and does not become null
	seen := map[string]bool{}
	for _, c := range commands {
		text, plain := c.(string)
		if !plain {
			text = encode(c)
		}
		switch hit := r.Match.MatchString(text); {
		case hit && (r.Drop || r.Once && seen[text]):
			r.used = true
			continue
		case hit && !r.Once:
			text, r.used = r.Match.ReplaceAllString(text, r.With), true
		}
		seen[text] = true
		if plain {
			for part := range strings.SplitSeq(text, Split) {
				out = append(out, part)
			}
			continue
		}
		if v, err := decode([]byte(text)); err == nil {
			c = v
		}
		out = append(out, c)
	}
	return out
}

// Difference is one place where the sides differ.
type Difference struct {
	Step, Place, Want, Got string
}

func (d Difference) String() string {
	return fmt.Sprintf("%s: %s\n    want: %s\n    got:  %s", d.Step, d.Place, d.Want, d.Got)
}

// Observe runs the steps on one side and returns what each caused.
func Observe(t testing.TB, s *Side, steps []Step) []obj {
	t.Helper()
	s.variables["pve"], s.variables["pbs"], s.variables["ssh port"], s.variables["self"] = s.PVE.URL, s.PBS.URL, strconv.Itoa(s.SSH.Port), s.URL
	out := make([]obj, len(steps))
	for i, step := range steps {
		out[i] = s.Run(t, step)
	}
	return out
}

func recording(name string) string { return filepath.Join("testdata", name+".json") }

// Record saves what Node did. A recording is the only copy of a behavior once
// Node's version of a route is deleted, so it is never replaced.
func Record(t testing.TB, name string, steps []Step, seen []obj) {
	t.Helper()
	for i, step := range steps {
		if step.Status != 0 && seen[i]["status"] != step.Status {
			t.Errorf("%s: Node answered %v, want %d: %s", step.Name, seen[i]["status"], step.Status, encode(seen[i]["body"]))
		}
		seen[i]["step"] = step.Name
	}
	if t.Failed() {
		return
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", " ")
	if err := e.Encode(seen); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(recording(name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(b.Bytes()); err != nil {
		t.Error(err)
	}
	if err := f.Close(); err != nil {
		t.Error(err)
	}
}

// Compare returns every difference between a recording of Node and what a side
// did. With port true, the side is the Go server, where the intended
// differences must appear.
func Compare(t testing.TB, name string, steps []Step, seen []obj, port bool) []Difference {
	t.Helper()
	raw, err := os.ReadFile(recording(name))
	if err != nil {
		t.Fatal(err)
	}
	v, err := decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	recorded, _ := v.(list)
	if len(recorded) != len(steps) {
		t.Fatalf("%s has %d steps, but %d are recorded", name, len(steps), len(recorded))
	}
	var out []Difference
	rules := map[*Rewrite]bool{}
	for i, step := range steps {
		want := recorded[i].(obj)
		if want["step"] != step.Name {
			t.Fatalf("step %d of %s is %q, but %q is recorded", i, name, step.Name, want["step"])
		}
		delete(want, "step")
		used := map[string]bool{}
		if port {
			narrow(step, want, seen[i], used)
			for _, r := range step.Rewrites {
				if rules[r] = true; r.More {
					r.beyond(want, seen[i])
					continue
				}
				r.apply(want, r.Place)
				r.apply(seen[i], r.Place)
			}
		}
		for _, d := range differences(step.Name, "", want, seen[i]) {
			intended := false
			for place := range step.Intended {
				if port && (d.Place == place || strings.HasPrefix(d.Place, place+".")) {
					intended, used[place] = true, true
				}
			}
			if !intended {
				out = append(out, d)
			}
		}
		for place := range step.Intended {
			if port && !used[place] {
				t.Errorf("%s: the intended difference in %s did not appear", step.Name, place)
			}
		}
	}
	for r := range rules {
		if !r.used {
			t.Errorf("%s: the intended difference in %s did not appear: %s", name, r.Place, r.Why)
		}
	}
	return out
}

// Places for differences in the calls to Proxmox that leave the rest compared.
const (
	onlyReads = "proxmox: reads"            // what is changed must match
	onlyMACs  = "proxmox: random addresses" // of network cards
)

var randomMAC = regexp.MustCompile(`BC:24:11(:[0-9A-F]{2}){3}`)

// narrow takes intended differences of these kinds out of what is compared.
func narrow(step Step, want, got obj, used map[string]bool) {
	if _, ok := step.Intended[onlyMACs]; ok {
		before, after := encode(want["proxmox"]), encode(got["proxmox"])
		used[onlyMACs] = !slices.Equal(randomMAC.FindAllString(before, -1), randomMAC.FindAllString(after, -1))
		for o, text := range map[*obj]string{&want: before, &got: after} {
			(*o)["proxmox"], _ = decode([]byte(randomMAC.ReplaceAllString(text, "BC:24:11:XX:XX:XX")))
		}
	}
	if _, ok := step.Intended[onlyReads]; ok {
		split := func(o obj) string {
			calls, _ := o["proxmox"].(list)
			var rest, read list
			for _, call := range calls {
				if c, _ := call.(obj); c["method"] == "GET" {
					read = append(read, call)
				} else {
					rest = append(rest, call)
				}
			}
			o["proxmox"] = rest
			return encode(read)
		}
		used[onlyReads] = split(want) != split(got)
	}
}

func differences(step, place string, a, b any) []Difference {
	join := func(key string) string {
		if place == "" {
			return key
		}
		return place + "." + key
	}
	switch a := a.(type) {
	case map[string]any:
		b, ok := b.(map[string]any)
		if !ok {
			break
		}
		keys := map[string]bool{}
		for k := range a {
			keys[k] = true
		}
		for k := range b {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		var out []Difference
		for _, k := range sorted {
			x, inA := a[k]
			y, inB := b[k]
			switch {
			case !inA:
				out = append(out, Difference{step, join(k), "missing", encode(y)})
			case !inB:
				out = append(out, Difference{step, join(k), encode(x), "missing"})
			default:
				out = append(out, differences(step, join(k), x, y)...)
			}
		}
		return out
	case []any:
		b, ok := b.([]any)
		if !ok {
			break
		}
		var out []Difference
		for i := range max(len(a), len(b)) {
			switch {
			case i >= len(a):
				out = append(out, Difference{step, join(strconv.Itoa(i)), "missing", encode(b[i])})
			case i >= len(b):
				out = append(out, Difference{step, join(strconv.Itoa(i)), encode(a[i]), "missing"})
			default:
				out = append(out, differences(step, join(strconv.Itoa(i)), a[i], b[i])...)
			}
		}
		return out
	}
	if x, y := encode(a), encode(b); x != y {
		return []Difference{{step, place, x, y}}
	}
	return nil
}
