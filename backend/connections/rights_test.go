package connections

import (
	"slices"
	"testing"
)

// SDN.Use and the guest agent are what tenants need first: a wall, a public address and a
// load balancer all change cards, and a balancer is run through its agent.
func TestNewRights(t *testing.T) {
	all := object{}
	for _, r := range rights {
		for _, p := range r.privileges {
			all[p] = 1.0
		}
	}
	lacking := func(change func(object)) (out []string) {
		has := object{}
		for p, v := range all {
			has[p] = v
		}
		change(has)
		for _, one := range judgeRights(object{"/": has}, "root@pam!x", nil) {
			if one.ID != "privileges" {
				out = append(out, one.ID)
			}
		}
		return out
	}
	for name, tt := range map[string]struct {
		change func(object)
		want   []string
	}{
		"all":                 {func(object) {}, nil},
		"no use of networks":  {func(o object) { delete(o, "SDN.Use") }, []string{"privileges.sdn-use"}},
		"no agent":            {func(o object) { delete(o, "VM.GuestAgent.Unrestricted") }, []string{"privileges.guest-agent"}},
		"Proxmox before VE 9": {func(o object) { delete(o, "VM.GuestAgent.Unrestricted"); o["VM.Monitor"] = 1.0 }, nil},
	} {
		if got := lacking(tt.change); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}
