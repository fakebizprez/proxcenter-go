package harness

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

const (
	ngLooks = "Go looks at everything an apply would take before it changes the network of a cluster. See docs/network-guard.md."
	ngFirst = "Go looks at the network of the cluster before it makes the pool, so a cluster that is down fails there. The guard has an answer of its own for that: 503 with a code."
)

// looked leaves the reads that the guard adds out of a step, and compares the rest.
// They are those of the table in docs/network-guard.md. A read that Node made too
// must still be there. places are the clusters it looks at, when it is not only the
// first.
func looked(s Step, places ...string) Step {
	if len(places) == 0 {
		places = []string{"proxmox"}
	}
	for _, place := range places {
		s.Rewrites = append(s.Rewrites, &Rewrite{Place: place, More: true, Why: ngLooks + " (" + s.Name + ")",
			Match: regexp.MustCompile(`"method":"GET","path":"[^"]*/api2/json(/cluster/sdn/(zones|vnets|controllers|fabrics/all|route-maps/entries|vnets/[^/"]+/subnets)","query":\{"pending":\["1"\]\}|/cluster/sdn/prefix-lists","query":\{"pending":\["1"\],"verbose":\["1"\]\}|/nodes(/[^/"]+/network)?","query":\{\})`)})
	}
	return s
}

// ngNotSent leaves out the apply, and the wait for it, of a step where Go does not
// apply.
func ngNotSent(s Step) Step {
	s.Rewrites = append(s.Rewrites, &Rewrite{Place: "proxmox", Drop: true, Why: "A node of the cluster is on and does not answer, so Go does not apply. See docs/network-guard.md.",
		Match: regexp.MustCompile(`"method":"PUT","path":"/api2/json/cluster/sdn"|/tasks/[^"]*reloadnetworkall[^"]*/status"`)})
	return s
}

// ngSettled gives the lists of the stand-in the same objects without a state, as
// they are after an apply. Node did not look at the state before it applied.
func ngSettled(calls ...string) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) { ngSettle(s.PVE, calls...) }
}

func ngSettle(p *PVE, calls ...string) {
	for _, call := range calls {
		rows, _ := p.Data(call).(list)
		out := list{}
		for _, r := range rows {
			row := obj{}
			for key, v := range r.(obj) {
				row[key] = v
			}
			if row["state"] == "deleted" {
				continue
			}
			changes, _ := row["pending"].(obj)
			for key, v := range changes {
				row[key] = v
			}
			delete(row, "state")
			delete(row, "pending")
			out = append(out, row)
		}
		p.Answer(call, out)
	}
}

// A rule for calls that Go makes in addition hides no call that it does not make
// any more.
func TestMoreCalls(t *testing.T) {
	calls := func(names string) obj {
		out := list{}
		for name := range strings.FieldsSeq(names) {
			out = append(out, obj{"path": name})
		}
		return obj{"proxmox": out}
	}
	for _, tt := range []struct {
		node, port string
		differ     int
		used       bool
	}{
		{"write", "look:a look:b write", 0, true},
		{"look:a write", "look:a look:a look:b write", 0, true},
		{"look:a write", "look:a write", 0, false},
		{"look:a write", "look:b write", 2, true}, // one that Node made is missing
		{"look:a look:a write", "look:a write", 2, false},
		{"write", "look:a write other", 1, true},
		{"", "look:a", 0, true},
	} {
		rule, want, got := &Rewrite{Place: "proxmox", Match: regexp.MustCompile(`"look:`), More: true}, calls(tt.node), calls(tt.port)
		rule.beyond(want, got)
		if found := differences("step", "", want, got); len(found) != tt.differ || rule.used != tt.used || !reflect.DeepEqual(want, calls(tt.node)) {
			t.Errorf("%q and %q: %v, used %v", tt.node, tt.port, found, rule.used)
		}
	}
}
