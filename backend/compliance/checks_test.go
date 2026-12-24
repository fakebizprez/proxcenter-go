package compliance

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"
)

// vector is what Node finds in some evidence. The certificates in it end at
// times that count from when it was made.
type vector struct {
	Now  float64
	Data struct {
		FirewallOptions  object
		Version          object
		Nodes            []object
		NodeDetails      map[string]object
		Users, Tfa       []object
		Resources        []object
		VMFirewalls      map[string]object
		VMSecurityGroups map[string]bool
		VMConfigs        map[string]object
		BackupJobs       []object
		Storages         []object
		HAResources      []object
		ReplicationJobs  []object
		Pools            []object
		SSHData          *struct {
			Nodes []struct {
				Node      string
				Available bool
				Sections  map[string]string
			}
		}
	}
	Checks [][5]any
	Score  score
	Nodes  [][2]any
}

func (v vector) evidence() *evidence {
	d := v.Data
	e := &evidence{firewall: d.FirewallOptions, version: d.Version, nodes: d.Nodes, users: d.Users, factors: d.Tfa, resources: d.Resources, backupJobs: d.BackupJobs, storages: d.Storages,
		ha: d.HAResources, replication: d.ReplicationJobs, pools: d.Pools, details: map[string]nodeDetails{}, guests: map[string]guestDetails{}}
	later := float64(time.Now().Unix()) - v.Now
	for name, n := range d.NodeDetails {
		var found nodeDetails
		found.subscription, _ = n["subscription"].(object)
		found.repositories, _ = n["aptRepos"].(object)
		found.firewall, _ = n["firewall"].(object)
		found.certificates = objects(n["certificates"])
		for _, c := range found.certificates {
			if end, ok := c["notafter"].(float64); ok {
				c["notafter"] = end + later
			}
		}
		e.details[name] = found
	}
	for key, f := range d.VMFirewalls {
		e.guests[key] = guestDetails{f, d.VMSecurityGroups[key], d.VMConfigs[key]}
	}
	if d.SSHData != nil {
		for _, n := range d.SSHData.Nodes {
			e.shells = append(e.shells, shellNode{n.Node, n.Available, n.Sections})
		}
	}
	return e
}

// The evidence is random, and the results are those of Node.
func TestChecksOfNode(t *testing.T) {
	raw, err := os.ReadFile("testdata/checks.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []vector
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for i, v := range vectors {
		e := v.evidence()
		found := runAll(e)
		if len(found) != len(v.Checks) {
			t.Fatalf("%d checks, Node has %d", len(found), len(v.Checks))
		}
		for j, c := range found {
			if got := [5]any{c.ID, c.Status, float64(c.Earned), c.Entity, c.Details}; got != v.Checks[j] {
				t.Errorf("%d:\n got %v\nwant %v", i, got, v.Checks[j])
			}
		}
		if got := sum(found); got != v.Score {
			t.Errorf("%d: score %+v, want %+v", i, got, v.Score)
		}
		var nodes [][2]any
		for _, n := range perNodeViews(e) {
			checks := []any{}
			for _, c := range n.Checks {
				checks = append(checks, []any{c.ID, c.Status, c.Details})
			}
			nodes = append(nodes, [2]any{n.Node, checks})
		}
		if v.Nodes != nil && !reflect.DeepEqual(nodes, v.Nodes) && len(nodes)+len(v.Nodes) > 0 {
			t.Errorf("%d: the views of the nodes differ", i)
		}
		if t.Failed() {
			return
		}
	}
}
