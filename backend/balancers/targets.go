package balancers

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// field is the network of a tenant that a balancer stands in, with what ProxCenter
// knows of it. A target is something in it, and nothing else: a balancer must never
// become a way into the network of the provider.
type field struct {
	Place    vdc.Place
	ID, Name string
	Bridge   string // what the cards on it are plugged into
	Subnet   string
	Range    netip.Prefix
	Gateway  netip.Addr
	DNS      []netip.Addr // its name servers, which may be in it

	kit    *api.Kit
	conn   proxmox.Connection
	given  []given
	guests map[int]member
	listed map[int]bool // all that the account sees on the cluster
	read   map[int]plugged
}

// given is an address that ProxCenter gave out. One without a guest is that of a
// balancer, or of a guest that is just being made.
type given struct {
	Connection, MAC string
	VMID            int
	Address         netip.Addr
}

// member is a guest in the resource pool of the vDC.
type member struct {
	VMID             int
	Type, Node, Name string
	Pool             string
	Tags             any
	Template         int
}

// plugged are the cards of a guest on the network, or why they are not known.
type plugged struct {
	cards []string
	err   error
}

func wrong(name, text string) error {
	return &api.Refusal{Status: http.StatusBadRequest, Body: object{"error": text, "code": "INVALID", "field": name}}
}

var (
	errNoNetwork = wrong("networkId", "There is no such network in this virtual datacenter")
	// One answer for everything that is not a guest here, so that nobody learns
	// anything about another tenant from it.
	errNoGuest = wrong("targets", noGuest)
	// A guest that only this caller may not see. He reads the same.
	errUnseen = wrong("targets", noGuest)
	// This one is for a target that is there already, so its number is no secret.
	errKeptOnly = wrong("targets", "This guest is a target already, but you do not see it here. So this listener can stay as it is, lose this target or be closed, and nothing else")
)

const noGuest = "There is no such guest in this virtual datacenter with an address in the network of the balancer. A container, or a guest whose address was not given out here, is chosen by its address"

// fieldOf reads a network of a vDC and the guests of the vDC. It checks no right.
func fieldOf(ctx context.Context, k *api.Kit, place, network string) (*field, error) {
	at, err := vdc.ByID(ctx, k.DB, place)
	if err != nil {
		return nil, err
	}
	f := &field{Place: at, kit: k, guests: map[int]member{}, listed: map[int]bool{}, read: map[int]plugged{}}
	var cidr, gateway *string
	var managed *bool
	var dns string
	// A network stretched over clusters keeps its addresses in one place.
	err = k.DB.QueryRow(ctx, `SELECT n.id, coalesce(nullif(n.display_name, ''), n.pve_name), n.pve_name, coalesce(shared.id, s.id, ''), s.cidr, s.gateway,
			s.ipam_enabled AND coalesce(nullif(n.zone_name, ''), nullif(v.sdn_zone_name, '')) IS NOT NULL, coalesce(s.dns_servers, '')
		FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id LEFT JOIN vdc_subnets s ON s.vnet_id = n.id
		LEFT JOIN tenant_network_members m ON m.vnet_id = n.id LEFT JOIN vdc_subnets shared ON shared.tenant_network_id = m.tenant_network_id
		WHERE n.id = $1 AND n.vdc_id = $2`, network, at.ID).Scan(&f.ID, &f.Name, &f.Bridge, &f.Subnet, &cidr, &gateway, &managed, &dns)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNoNetwork
	}
	if err != nil {
		return nil, fmt.Errorf("look up the network of a balancer: %w", err)
	}
	if cidr == nil || gateway == nil || managed == nil || !*managed {
		return nil, wrong("networkId", "A balancer needs a network with a subnet whose addresses are managed here")
	}
	if f.Range, err = netip.ParsePrefix(*cidr); err == nil {
		f.Range = f.Range.Masked()
		f.Gateway, err = netip.ParseAddr(*gateway)
	}
	if err != nil || !f.Range.Addr().Is4() {
		return nil, fmt.Errorf("the subnet %s has no usable range: %s with %s", f.Subnet, *cidr, *gateway)
	}
	for server := range strings.SplitSeq(dns, ",") {
		if ip, err := netip.ParseAddr(strings.TrimSpace(server)); err == nil {
			f.DNS = append(f.DNS, ip)
		}
	}
	if err := f.addresses(ctx); err != nil {
		return nil, err
	}
	if f.conn, err = k.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), at.Connection); err != nil {
		return nil, err
	}
	all, err := proxmox.Get[[]member](ctx, k.Proxmox, f.conn, "/cluster/resources?type=vm")
	if err != nil {
		return nil, err
	}
	for _, g := range all {
		f.listed[g.VMID] = true
		if g.Pool == at.Pool && g.Pool != "" && g.Template == 0 {
			f.guests[g.VMID] = g
		}
	}
	return f, nil
}

func (f *field) addresses(ctx context.Context) error {
	rows, err := f.kit.DB.Query(ctx, `SELECT connection_id, mac, coalesce(vmid, 0), ip FROM vdc_ipam_allocations WHERE subnet_id = $1 ORDER BY ip_int`, f.Subnet)
	if err == nil {
		f.given, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (g given, err error) {
			var text string
			if err = row.Scan(&g.Connection, &g.MAC, &g.VMID, &text); err == nil {
				g.Address, err = netip.ParseAddr(text)
			}
			return g, err
		})
	}
	if err != nil {
		return fmt.Errorf("list the addresses of a network: %w", err)
	}
	return nil
}

// fits refuses a network that a balancer cannot stand in. public is the network of its
// public address.
func (f *field) fits(public netip.Prefix) error {
	switch {
	case f.Range.Bits() > 29:
		return wrong("networkId", "This network is too small for a balancer and its targets")
	case k8s.BlockedRange(f.Range):
		return wrong("networkId", "The addresses of this network have a special meaning, so nothing there can be reached")
	case public.IsValid() && f.Range.Overlaps(public):
		return wrong("networkId", "This network overlaps the public one, so a machine on both would mix them up")
	}
	return nil
}

// room refuses a network without two free addresses for a new balancer. Somebody may
// be faster, so the one that gives them out has the last word.
func (f *field) room() error {
	used := map[netip.Addr]bool{}
	for _, g := range f.given {
		used[g.Address] = f.forGuests(g.Address)
	}
	for _, ip := range f.DNS {
		used[ip] = f.forGuests(ip)
	}
	free := 1<<(32-f.Range.Bits()) - 3 // without the first, the last and the gateway
	for _, counts := range used {
		if counts {
			free--
		}
	}
	if free < 2 {
		return wrong("networkId", "This network has no two free addresses for a balancer")
	}
	return nil
}

// forGuests reports whether an address is one that a guest can have.
func (f *field) forGuests(ip netip.Addr) bool {
	return f.Range.Contains(ip) && ip != f.Gateway && ip != f.Range.Addr() && f.Range.Contains(ip.Next())
}

// typed says what is wrong with an address that somebody typed in, or nil.
func (f *field) typed(ip netip.Addr) error {
	switch {
	case !ip.IsValid() || !ip.Is4():
		return wrong("targets", "A target is a guest by its number, or an IPv4 address")
	case !f.Range.Contains(ip):
		return wrong("targets", fmt.Sprintf("%s is not in the network of the balancer, %s", ip, f.Range))
	case !f.forGuests(ip):
		return wrong("targets", fmt.Sprintf("%s is the gateway, or the first or last address of the network", ip))
	case slices.ContainsFunc(f.given, func(g given) bool { return g.VMID == 0 && g.Address == ip }):
		return wrong("targets", fmt.Sprintf("%s belongs to a balancer, or to a guest that is just being made", ip))
	}
	return nil
}

// has reports whether a guest has a card on the network with a hardware address. What
// the guest says about itself counts only for that. Its addresses are those that
// ProxCenter gave out.
func (f *field) has(ctx context.Context, g member, mac string) (bool, error) {
	p, known := f.read[g.VMID]
	if !known {
		p.cards, p.err = f.cards(ctx, g)
		f.read[g.VMID] = p
	}
	return slices.ContainsFunc(p.cards, func(own string) bool { return strings.EqualFold(own, mac) }), p.err
}

// gone reports whether nobody has the number of a guest that is not in the list. Proxmox
// leaves out of the list what the account may not see, but it refuses a number that is
// taken.
func (f *field) gone(ctx context.Context, vmid int) (bool, error) {
	number, err := marked.Ask(ctx, f.kit.Proxmox, f.conn, vmid)
	if number == marked.Taken {
		err = errors.New("the account does not see this guest")
	}
	return number.Free(), err
}

func (f *field) config(ctx context.Context, g member) (object, error) {
	return proxmox.Get[object](ctx, f.kit.Proxmox, f.conn, "/nodes/"+proxmox.Escape(g.Node)+"/"+g.Type+"/"+strconv.Itoa(g.VMID)+"/config")
}

func (f *field) cards(ctx context.Context, g member) (out []string, err error) {
	config, err := f.config(ctx, g)
	if err != nil {
		return nil, err
	}
	for _, name := range marked.Cards(config) {
		line := loose.Text(config[name])
		bridge, mac := ipam.Line(line)
		if g.Type == "lxc" {
			mac = hardwareOf(line)
		}
		if bridge == f.Bridge && mac != "" {
			out = append(out, mac)
		}
	}
	return out, nil
}

// hardwareOf reads the address of the card of a container.
func hardwareOf(line string) string {
	for part := range strings.SplitSeq(line, ",") {
		if mac, is := strings.CutPrefix(strings.TrimSpace(part), "hwaddr="); is {
			return strings.ToUpper(mac)
		}
	}
	return ""
}

// of returns the address of a guest that ProxCenter gave to a card, or to any of its
// cards when mac is empty.
func (f *field) of(vmid int, mac string) (given, bool) {
	i := slices.IndexFunc(f.given, func(g given) bool {
		return g.VMID == vmid && g.Connection == f.Place.Connection && (mac == "" || strings.EqualFold(g.MAC, mac)) && f.forGuests(g.Address)
	})
	if i < 0 {
		return given{}, false
	}
	return f.given[i], true
}

// settle checks a target that somebody saves, and gives a guest its address. A guest
// that was chosen before keeps its card, so a new guest with the same number is not
// the target. It also stays while it cannot be read, because its node may only be off, and
// then somebody may want to change just the others.
func (f *field) settle(c *api.Call, t *target) error {
	if t.VMID == 0 {
		t.MAC = ""
		return f.typed(t.Address)
	}
	// One that is not here now may come back, so the right counts as if it were.
	g, member := f.guests[t.VMID]
	on := authz.VM(f.Place.Connection, g.Node, cmp.Or(g.Type, "qemu"), strconv.Itoa(t.VMID))
	on.Pool, on.Tags = f.Place.Pool, tenant.Tags(g.Tags)
	if err := c.Can("vm.view", on); refusedAs(err, http.StatusForbidden) {
		return errUnseen
	} else if err != nil {
		return err
	}
	if !member {
		return errNoGuest
	}
	own, known := f.of(t.VMID, t.MAC)
	if !known {
		return errNoGuest
	}
	is, err := f.has(c.Context(), g, own.MAC)
	if err != nil && t.MAC == "" {
		return err
	}
	if err == nil && !is {
		return errNoGuest
	}
	t.Address, t.MAC = own.Address, strings.ToUpper(own.MAC)
	return nil
}

// follow gives the targets that are guests the addresses that their cards have now, also
// one that is no target any more.
func (f *field) follow(stored []listener) (out []listener, moved bool) {
	out = slices.Clone(stored)
	for i := range out {
		out[i].Targets = slices.Clone(out[i].Targets)
		for j := range out[i].Targets {
			t := &out[i].Targets[j]
			if t.VMID == 0 || t.MAC == "" {
				continue
			}
			if own, known := f.of(t.VMID, t.MAC); known && own.Address != t.Address {
				t.Address, moved = own.Address, true
			}
		}
	}
	return out, moved
}

// serves reports whether a stored target is one at this moment, and gives it the address it
// has. The rules are the same as when somebody saved it. While a guest cannot be read, its
// address stays.
func (f *field) serves(ctx context.Context, t *target) bool {
	if t.VMID == 0 {
		return f.typed(t.Address) == nil
	}
	g, member := f.guests[t.VMID]
	own, known := f.of(t.VMID, t.MAC)
	if !known || t.MAC == "" || !member && f.listed[t.VMID] {
		return false
	}
	var is bool
	var err error
	if member {
		is, err = f.has(ctx, g, t.MAC)
	} else if gone, no := f.gone(ctx, t.VMID); gone {
		return false
	} else {
		err = no
	}
	if err != nil {
		f.kit.Log.Warn("cannot read a target of a balancer, so it stays", "connection", f.Place.Connection, "vmid", t.VMID, "error", err)
	}
	t.Address = own.Address
	return is || err != nil
}

// now returns the listeners with the targets they have at this moment. Who breaks a rule is
// left out: a guest that is gone, left the vDC or was replaced, and an address that is no
// target any more.
func (f *field) now(ctx context.Context, stored []listener) ([]listener, error) {
	out := slices.Clone(stored)
	for i := range out {
		var targets []target
		for _, t := range out[i].Targets {
			if f.serves(ctx, &t) {
				targets = append(targets, t)
			}
		}
		out[i].Targets = targets
	}
	return out, ctx.Err()
}
