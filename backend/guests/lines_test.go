package guests

import (
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func TestNetworksOfATenant(t *testing.T) {
	n := &networks{names: []string{"vnet", "vmbr1"}, by: map[string]*network{"vnet": {}, "vmbr1": {shared: true, vlans: [][2]int{{100, 110}, {200, 200}}}}}
	for card, problem := range map[string]string{
		"virtio,bridge=vnet":                                "",
		"virtio,bridge=vnet,tag=5":                          "not allowed on SDN network",
		"virtio,bridge=vmbr1":                               "",
		"virtio,bridge=vmbr1,tag=105":                       "",
		"virtio,bridge=vmbr1, TAG=105 ,trunks=200":          "",
		"virtio,bridge=vmbr1,tag=111":                       "VLAN tag 111",
		"virtio,bridge=vmbr1,trunks=100-110;200":            "",
		"virtio,bridge=vmbr1,trunks=100-111":                "VLAN tag 111",
		"virtio,bridge=vmbr1,trunks=1-4294967295":           "VLAN tag NaN",
		"virtio,bridge=vmbr1,trunks=1-99999999999999999999": "VLAN tag NaN",
		"virtio,bridge=vmbr1,tag=":                          "VLAN tag NaN",
		"virtio,bridge=vmbr1,trunks=110-100":                "VLAN tag NaN",
		"virtio,bridge=vmbr1,tag=105,tag=500":               "Duplicate",
		"virtio,bridge=vmbr9":                               `Bridge "vmbr9" is not authorized for this vDC. Allowed: vnet, vmbr1`,
		"virtio":                                            "must specify an authorised bridge",
	} {
		if got := n.check(card); (got == "") != (problem == "") || !strings.Contains(got, problem) {
			t.Errorf("%s: %q, want %q", card, got, problem)
		}
	}
}

func TestLimitsOfAPolicy(t *testing.T) {
	five, ten := 5, 10
	policies := map[string]tenant.StoragePolicy{"fast": {IOPSRd: &five, MBpsWr: &ten}, "free": {}}
	for line, want := range map[string]string{
		"fast:vm-1-disk-0,iops_rd=99,size=1G,mbps_wr_max=7,iops_rd_max_length=3": "fast:vm-1-disk-0,size=1G,iops_rd=5,mbps_wr=10",
		"free:vm-1-disk-0,iops=99,size=1G":                                       "free:vm-1-disk-0,size=1G",
		"slow:vm-1-disk-0,iops=99":                                               "slow:vm-1-disk-0,iops=99",
		"fast:../x,iops=99":                                                      "fast:../x,iops=99",
		"fast:a,iops=1,iops=2":                                                   "fast:a,iops=1,iops=2",
		"none,media=cdrom":                                                       "none,media=cdrom",
		"/dev/sda,iops=1":                                                        "/dev/sda,iops=1",
	} {
		if got := withLimits(line, policies); got != want {
			t.Errorf("%s: %s, want %s", line, got, want)
		}
	}
}

func TestSortedKeys(t *testing.T) {
	if got := sortedKeys(map[string]int{"net10": 0, "net2": 0, "name": 0, "scsi0": 0}); !slices.Equal(got, []string{"name", "net2", "net10", "scsi0"}) {
		t.Error(got)
	}
}

func TestNotes(t *testing.T) {
	const good = "<!-- pxc-secure:v1:0123456789abcdef:AAAAAAAAAAAAAAAAAAAAAA:600000:BBBBBBBBBBBBBBBB:Q0ND -->"
	lookalike := strings.Replace(good, "600000", "000009", 1)
	for description, want := range map[string]struct {
		notes  string
		sealed bool
	}{
		"plain ":                   {"plain ", false},
		good:                       {"", true},
		"a \n\n" + good:            {"a", true},
		good + "\n b ":             {"b ", true},
		"a\n" + good + "\ufeff\nb": {"a\n\nb", true},
		lookalike + "\n" + good:    {lookalike, true},
		lookalike:                  {lookalike, false},
		good + good:                {good, true},
	} {
		notes, block := splitNotes(description)
		if notes != want.notes || (block != nil) != want.sealed {
			t.Errorf("%q: %q, %v", description, notes, block)
		}
	}
	secret := good
	if got := joinNotes("a \n", &secret); got != "a\n\n"+good {
		t.Errorf("%q", got)
	}
	if got := joinNotes(" \n", &secret); got != good {
		t.Errorf("%q", got)
	}
	if _, ok := fingerprint(good + " "); ok {
		t.Error("a block with something after it passed")
	}
}

func TestDuration(t *testing.T) {
	for seconds, want := range map[float64]string{5: "5s", 60: "1m 0s", 125: "2m 5s", 3700: "1h 1m", 90061: "25h 1m"} {
		if got := duration(seconds); got != want {
			t.Errorf("%v: %s, want %s", seconds, got, want)
		}
	}
}
