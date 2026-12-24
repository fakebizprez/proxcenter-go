package guests

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// This file reads the lines of a guest's configuration: network cards such as
// "virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=5", and disks such as
// "local-lvm:vm-100-disk-0,size=32G".

var (
	networkCard = regexp.MustCompile(`^net[0-9]+$`)
	dataDisk    = regexp.MustCompile(`^(?:scsi|virtio|ide|sata)[0-9]+$`)
	bridgeOf    = regexp.MustCompile(`bridge=([^,]+)`)
	tagsOf      = regexp.MustCompile(`(?i)(?:^|,)\s*tag=([^,]*)`)
	trunksOf    = regexp.MustCompile(`(?i)(?:^|,)\s*trunks=([^,]*)`)
	vlanIDs     = regexp.MustCompile(`^([0-9]+)(?:-([0-9]+))?$`)
	driveOption = regexp.MustCompile(`^([a-z][a-z0-9_-]*)=(.*)$`)
	storageID   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`)
	volumeName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+ ()/-]*$`)
	limitOption = regexp.MustCompile(`^(?:mbps|iops)(?:_rd|_wr)?(?:_max)?$|^iops(?:_rd|_wr)?_max_length$`)
)

// sortedKeys orders "net2" before "net10".
func sortedKeys[V any](m map[string]V) []string {
	split := func(s string) (string, int) {
		at := len(strings.TrimRight(s, "0123456789"))
		n, _ := strconv.Atoi(s[at:])
		return s[:at], n
	}
	return slices.SortedFunc(maps.Keys(m), func(a, b string) int {
		nameA, a1 := split(a)
		nameB, b1 := split(b)
		return cmp.Or(strings.Compare(nameA, nameB), cmp.Compare(a1, b1), strings.Compare(a, b))
	})
}

func networkCards(config object) []string {
	return slices.DeleteFunc(sortedKeys(config), func(key string) bool { return !networkCard.MatchString(key) })
}

// networks is what a tenant may name in a network card, in the order Node lists
// it.
type networks struct {
	names []string
	by    map[string]*network
}

type network struct {
	shared bool
	vlans  [][2]int // on a shared bridge
}

// allowedNetworks reads the networks of the virtual datacenters of a tenant on
// a cluster. It is nil when the tenant has none there, so nothing limits it.
func allowedNetworks(c *api.Call, connection string) (*networks, error) {
	type row struct {
		VNets, Bridges, Pools []string
		From, To              []int
	}
	rows, err := c.DB.Query(c.Context(), `SELECT
		ARRAY(SELECT pve_name FROM vdc_vnets WHERE vdc_id = v.id ORDER BY created_at, id),
		ARRAY(SELECT bridge FROM vdc_shared_bridges WHERE vdc_id = v.id ORDER BY created_at, id),
		ARRAY(SELECT bridge FROM vdc_vlan_pools WHERE vdc_id = v.id ORDER BY id),
		ARRAY(SELECT range_start FROM vdc_vlan_pools WHERE vdc_id = v.id ORDER BY id),
		ARRAY(SELECT range_end FROM vdc_vlan_pools WHERE vdc_id = v.id ORDER BY id)
		FROM vdcs v WHERE v.tenant_id = $1 AND v.connection_id = $2 AND v.enabled ORDER BY v.created_at, v.id`, c.Caller.Tenant, connection)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil || len(found) == 0 {
		return nil, err
	}
	n := &networks{by: map[string]*network{}}
	add := func(name string, shared bool) {
		if n.by[name] == nil {
			n.names = append(n.names, name)
			n.by[name] = &network{shared: shared}
		}
	}
	for _, r := range found {
		for _, name := range r.VNets {
			add(name, false)
		}
		for _, name := range r.Bridges {
			add(name, true)
		}
		// A pool opens no bridge that the vDC does not share.
		for i, name := range r.Pools {
			if b := n.by[name]; b != nil && b.shared {
				b.vlans = append(b.vlans, [2]int{r.From[i], r.To[i]})
			}
		}
	}
	return n, nil
}

const notANumber = -1

// check says why a tenant may not use a network card, or "".
func (n *networks) check(card string) string {
	m := bridgeOf.FindStringSubmatch(card)
	if m == nil {
		// QEMU would connect it through the host, past every rule.
		return "A network interface must specify an authorised bridge. Allowed: " + strings.Join(n.names, ", ")
	}
	bridge := m[1]
	on := n.by[bridge]
	if on == nil {
		return `Bridge "` + bridge + `" is not authorized for this vDC. Allowed: ` + strings.Join(n.names, ", ")
	}
	var tags []int
	for _, key := range []*regexp.Regexp{tagsOf, trunksOf} {
		found := key.FindAllStringSubmatch(card, 2)
		if len(found) > 1 {
			return "Duplicate tag= or trunks= keys are not allowed in a network config"
		}
		if len(found) == 1 {
			tags = append(tags, vlanList(found[0][1])...)
		}
	}
	if len(tags) > 0 && !on.shared {
		return `VLAN tags are not allowed on SDN network "` + bridge + `" (the network carries its own tag)`
	}
	for _, tag := range tags {
		if !slices.ContainsFunc(on.vlans, func(r [2]int) bool { return tag >= r[0] && tag <= r[1] && tag != notANumber }) {
			text := "NaN" // as Node writes it
			if tag != notANumber {
				text = strconv.Itoa(tag)
			}
			return "VLAN tag " + text + ` on bridge "` + bridge + `" is outside your vDC's VLAN pools`
		}
	}
	return ""
}

// vlanList reads "10;20-25". A list that is wrong or too long holds only
// notANumber, which is in no range.
func vlanList(s string) []int {
	const most = 4094 // the highest VLAN there is
	var out []int
	for _, item := range strings.Split(strings.ReplaceAll(s, ",", ";"), ";") {
		m := vlanIDs.FindStringSubmatch(strings.TrimFunc(item, space))
		if m == nil {
			return []int{notANumber}
		}
		from, err := strconv.Atoi(m[1])
		to := from
		if m[2] != "" && err == nil {
			to, err = strconv.Atoi(m[2])
		}
		if err != nil || to < from || to-from >= most || len(out)+to-from+1 > most {
			return []int{notANumber}
		}
		for id := from; id <= to; id++ {
			out = append(out, id)
		}
	}
	return out
}

// withLimits replaces the speed limits of a disk by those of the policy of its
// storage. Without a policy, or when the line is not in the usual form, it
// returns the line as it is.
func withLimits(line string, policies map[string]tenant.StoragePolicy) string {
	parts := strings.Split(strings.TrimFunc(line, space), ",")
	head := strings.TrimFunc(parts[0], space)
	storage, volume, ok := strings.Cut(head, ":")
	policy, limited := policies[storage]
	if !ok || !limited || !storageID.MatchString(storage) || !volumeName.MatchString(volume) || slices.Contains(strings.Split(volume, "/"), "..") {
		return line
	}
	out, seen := []string{head}, map[string]bool{}
	for _, part := range parts[1:] {
		m := driveOption.FindStringSubmatch(strings.TrimFunc(part, space))
		if m == nil || seen[m[1]] {
			return line
		}
		seen[m[1]] = true
		if !limitOption.MatchString(m[1]) {
			out = append(out, m[0])
		}
	}
	for _, limit := range []struct {
		name  string
		value *int
	}{{"iops_rd", policy.IOPSRd}, {"iops_wr", policy.IOPSWr}, {"mbps_rd", policy.MBpsRd}, {"mbps_wr", policy.MBpsWr}} {
		if limit.value != nil {
			out = append(out, limit.name+"="+strconv.Itoa(*limit.value))
		}
	}
	return strings.Join(out, ",")
}
