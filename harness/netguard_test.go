package harness

import (
	"regexp"
	"testing"
)

const (
	ngLooks = "Go looks at everything an apply would take before it changes the network of a cluster. See docs/network-guard.md."
	ngFirst = "Go looks at the network of the cluster before it makes the pool, so a cluster that is down fails there."
)

// looked leaves the reads of the guard out of a step, and compares the rest. They
// are those of the table in docs/network-guard.md. places are the clusters it
// looks at, when it is not only the first.
func looked(s Step, places ...string) Step {
	if len(places) == 0 {
		places = []string{"proxmox"}
	}
	for _, place := range places {
		s.Rewrites = append(s.Rewrites, &Rewrite{Place: place, Drop: true, Why: ngLooks + " (" + s.Name + ")",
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
