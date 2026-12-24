package k8snodes

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func TestShort(t *testing.T) {
	for in, want := range map[string]string{"Worker-1.lab.test": "worker-1", "worker-1": "worker-1", "": ""} {
		if got := Short(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestCoverage(t *testing.T) {
	g := &Guest{VMID: 100, Node: "pve1", Tags: []string{"No-Backup"}}
	jobs := []tenant.Row{{"id": "a", "vmid": "100"}}
	for name, test := range map[string]struct {
		jobs   []tenant.Row
		tag    string
		reason string
		ids    int
	}{
		"backed up, whatever its tag": {jobs, "no-backup", "", 1},
		"needs none":                  {[]tenant.Row{}, "no-backup", "opted_out", 0},
		"no tag is set":               {[]tenant.Row{}, "", "no_job", 0},
		"unreadable":                  {nil, "no-backup", "jobs_unreadable", 0},
	} {
		got := coverageOf(g, test.jobs, test.tag)
		if got.Reason != test.reason || got.Covered != (test.reason == "") || got.Jobs == nil || len(got.Jobs) != test.ids {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
