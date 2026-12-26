package client

import (
	"slices"
	"testing"
)

// The server writes the numbers of guests as texts for everybody but a super admin,
// as the original did.
func TestInventoryOfOthers(t *testing.T) {
	c, _, _ := signedIn(t)
	ctx := t.Context()
	guests := func(c *Client) (out []int) {
		t.Helper()
		v, err := c.Inventory(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		for _, cluster := range v.Clusters {
			for _, n := range cluster.Nodes {
				for _, g := range n.Guests {
					out = append(out, g.VMID)
				}
			}
		}
		return out
	}
	all := guests(c)
	if !slices.Contains(all, 100) || !slices.Contains(all, 200) {
		t.Fatalf("a super admin sees %v", all)
	}
	if got := guests(memberOf(t, c, theTenant(ctx, t, c, Provider), "vic@example.test", "role_viewer")); !slices.Equal(got, all) {
		t.Errorf("a viewer sees %v, and a super admin %v", got, all)
	}
}
