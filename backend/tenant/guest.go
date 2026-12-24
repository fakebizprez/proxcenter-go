package tenant

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Guest is a guest of a cluster as Proxmox lists it.
type Guest struct {
	VMID             int
	Type, Node, Pool string
}

// GuestRef names one guest.
type GuestRef struct{ Connection, Type, Node, VMID string }

var (
	digits         = regexp.MustCompile(`^[0-9]+$`)
	nodeName       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
	connectionID   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	haService      = regexp.MustCompile(`^(vm|ct):([0-9]+)$`)
	replicationJob = regexp.MustCompile(`^([0-9]+)-[0-9]+$`)
)

func isGuestType(s string) bool { return s == "qemu" || s == "lxc" }

// CheckGuestPath refuses a guest type, node or VM id that is not in the right
// form, because they become part of a Proxmox address.
func CheckGuestPath(guestType, node, vmid string) error {
	switch {
	case !isGuestType(guestType):
		return refuse(http.StatusBadRequest, "Invalid type")
	case !nodeName.MatchString(node):
		return refuse(http.StatusBadRequest, "Invalid node name")
	case !digits.MatchString(vmid):
		return refuse(http.StatusBadRequest, "Invalid vmid")
	}
	return nil
}

// ParseGuestKey reads "connection:type:node:vmid".
func ParseGuestKey(key string) (GuestRef, error) {
	parts := strings.Split(key, ":")
	if len(parts) != 4 {
		return GuestRef{}, refuse(http.StatusBadRequest, "Invalid vmKey format. Expected connId:type:node:vmid")
	}
	g := GuestRef{Connection: parts[0], Type: parts[1], Node: parts[2], VMID: parts[3]}
	bad := ""
	switch {
	case !connectionID.MatchString(g.Connection):
		bad = "connection id"
	case !isGuestType(g.Type):
		bad = "type"
	case !nodeName.MatchString(g.Node):
		bad = "node name"
	case !digits.MatchString(g.VMID):
		bad = "vmid"
	default:
		return g, nil
	}
	return GuestRef{}, refuse(http.StatusBadRequest, "Invalid vmKey: "+bad)
}

// HAGuest reads a high availability service id: "vm:100" or "ct:101".
func HAGuest(sid string) (guestType, vmid string, ok bool) {
	m := haService.FindStringSubmatch(sid)
	if m == nil {
		return "", "", false
	}
	if m[1] == "vm" {
		return "qemu", m[2], true
	}
	return "lxc", m[2], true
}

// ReplicationGuest reads the VM id in a replication job id: "100-0".
func ReplicationGuest(job string) (vmid string, ok bool) {
	m := replicationJob.FindStringSubmatch(job)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// GuestCheck names the guests a request is about.
type GuestCheck struct {
	Connection, Type, Node string
	AnyType, AnyNode       bool // the request does not know them
	VMIDs                  []string
	// AllowMoved accepts a guest that now runs on another node of the vDC.
	AllowMoved bool
}

func unverifiable(cause error) error {
	return &Refusal{Status: http.StatusServiceUnavailable, Message: "Unable to verify guest vDC scope", cause: cause}
}

// CheckGuests refuses an IaaS tenant a guest outside its vDCs. A permission
// check is not enough, because a tenant's roles are global inside the tenant. A
// guest of someone else and one that does not exist get the same answer. infra
// must cover all vDCs.
func (i Infra) CheckGuests(ctx context.Context, pve PVE, q GuestCheck) error {
	scope, masked := i.Mask()
	if !masked {
		return nil
	}
	outside := refuse(http.StatusForbidden, "Guest outside your vDC scope")
	cluster := scope.On(q.Connection)
	if !q.AnyNode && !cluster.Nodes.Has(q.Node) || len(cluster.Pools) == 0 || len(q.VMIDs) == 0 {
		return outside
	}
	guests, err := pve.Guests(ctx, q.Connection)
	if err != nil {
		return unverifiable(err)
	}
	for _, vmid := range q.VMIDs {
		at := slices.IndexFunc(guests, func(g Guest) bool {
			return (q.AnyType || g.Type == q.Type) && strconv.Itoa(g.VMID) == vmid
		})
		if at < 0 || guests[at].Pool == "" || !cluster.Pools.Has(guests[at].Pool) {
			return refuse(http.StatusNotFound, "Guest not found")
		}
		node := guests[at].Node
		if !cluster.Nodes.Has(node) || !q.AllowMoved && !q.AnyNode && node != q.Node {
			return outside
		}
	}
	return nil
}

// CheckGuests checks the form of the names, then does Infra.CheckGuests for all
// vDCs of the tenant. Any failed lookup is refused with 503.
func (s *Store) CheckGuests(ctx context.Context, pve PVE, tenantID string, q GuestCheck) error {
	for _, vmid := range append([]string{"0"}, q.VMIDs...) { // the type and node even without a guest
		guestType, node := q.Type, q.Node
		if q.AnyType {
			guestType = "qemu"
		}
		if q.AnyNode {
			node = "any"
		}
		if err := CheckGuestPath(guestType, node, vmid); err != nil {
			return err
		}
	}
	infra, err := s.Infra(ctx, tenantID, "")
	if err != nil {
		return unverifiable(err)
	}
	return infra.CheckGuests(ctx, pve, q)
}

// VisibleGuests tells which guests of a cluster a tenant may see. The zero
// value shows none.
type VisibleGuests struct {
	all  bool
	keys Set
}

// All reports whether every guest is visible.
func (v VisibleGuests) All() bool { return v.all }

// Has reports whether a guest is visible. An empty type means either type.
func (v VisibleGuests) Has(guestType, vmid string) bool {
	if guestType == "" {
		return v.all || v.keys.Has("qemu:"+vmid) || v.keys.Has("lxc:"+vmid)
	}
	return v.all || v.keys.Has(guestType+":"+vmid)
}

// VisibleGuests asks the cluster for its guests, only for an IaaS tenant with a
// vDC there. If that fails, the answer is a refusal with 503.
func (i Infra) VisibleGuests(ctx context.Context, pve PVE, connection string) (VisibleGuests, error) {
	scope, masked := i.Mask()
	if !masked || len(scope.On(connection).Pools) == 0 {
		return i.PickGuests(connection, nil), nil
	}
	guests, err := pve.Guests(ctx, connection)
	if err != nil {
		return VisibleGuests{}, unverifiable(err)
	}
	return i.PickGuests(connection, guests), nil
}

// PickGuests is VisibleGuests for a caller that already has the list.
func (i Infra) PickGuests(connection string, guests []Guest) VisibleGuests {
	scope, masked := i.Mask()
	if !masked {
		return VisibleGuests{all: true}
	}
	cluster, keys := scope.On(connection), Set{}
	for _, g := range guests {
		if isGuestType(g.Type) && cluster.ShowsGuest(g.Node, g.Pool) {
			keys.add(g.Type + ":" + strconv.Itoa(g.VMID))
		}
	}
	return VisibleGuests{keys: keys}
}
