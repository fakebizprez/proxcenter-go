// Package ipam gives guests their addresses on the networks of virtual
// datacenters. The table vdc_ipam_allocations has one row for each network card
// with an address. Ported from legacy/frontend/src/lib/vdc/ipam.ts, ipamScan.ts,
// ipamSync.ts and the lookup of networks in vnets.ts.
//
// Intended differences from Node:
//
//   - The configurations of the guests are read each time an address is given
//     out, and only then. Node keeps what it read for a minute.
//   - No address is given out while the configuration of a guest cannot be read,
//     because that guest may use it. Node goes on without it.
//   - Two requests that pick the same free address at once each get one. In Node
//     the second fails.
package ipam

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Subnet is a network whose addresses are managed here.
type Subnet struct {
	ID      string
	CIDR    string
	Gateway string
	DNS     []string

	vdc, vnet, name, pool string
}

// Taken is an address that cannot be had: it is outside the subnet, the
// gateway, or in use.
type Taken struct{ IP string }

func (e *Taken) Error() string {
	return "IP " + e.IP + " is not available (out of range, gateway, or already allocated)"
}

// ErrFull means a subnet has no free address left.
var ErrFull = errors.New("no free IP available in the subnet")

// ByBridge returns the subnet behind the bridge of a network card, or nil when
// its addresses are not managed here.
func ByBridge(ctx context.Context, db *pgxpool.Pool, connection, bridge string) (*Subnet, error) {
	if bridge == "" {
		return nil, nil
	}
	s := &Subnet{name: bridge}
	var dns string
	// A network stretched over clusters keeps its addresses in one place.
	err := db.QueryRow(ctx, `SELECT v.id, n.id, v.pve_pool_name, coalesce(shared.id, s.id), s.cidr, s.gateway, coalesce(s.dns_servers, '')
		FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id JOIN vdc_subnets s ON s.vnet_id = n.id
		LEFT JOIN tenant_network_members m ON m.vnet_id = n.id LEFT JOIN vdc_subnets shared ON shared.tenant_network_id = m.tenant_network_id
		WHERE n.pve_name = $2 AND v.connection_id = $1 AND v.enabled AND s.ipam_enabled AND coalesce(nullif(n.zone_name, ''), nullif(v.sdn_zone_name, '')) IS NOT NULL
		LIMIT 1`, connection, bridge).Scan(&s.vdc, &s.vnet, &s.pool, &s.ID, &s.CIDR, &s.Gateway, &dns)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up a network: %w", err)
	}
	for server := range strings.SplitSeq(dns, ",") {
		if server = strings.TrimSpace(server); server != "" {
			s.DNS = append(s.DNS, server)
		}
	}
	return s, nil
}

// Config writes an address of the subnet for cloud-init.
func (s *Subnet) Config(ip string) string {
	if _, bits, ok := strings.Cut(s.CIDR, "/"); ok {
		ip += "/" + bits
	}
	return "ip=" + ip + ",gw=" + s.Gateway
}

func number(ip netip.Addr) uint32 { b := ip.As4(); return binary.BigEndian.Uint32(b[:]) }

func address(n uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b).String()
}

func parse(ip string) (uint32, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() {
		return 0, false
	}
	return number(a), true
}

// bounds returns the first and the last address for guests.
func (s *Subnet) bounds() (low, high uint32, err error) {
	p, err := netip.ParsePrefix(s.CIDR)
	if err != nil || !p.Addr().Is4() {
		return 0, 0, fmt.Errorf("subnet %s has an invalid range: %s", s.ID, s.CIDR)
	}
	low = number(p.Masked().Addr())
	high = low | uint32(1<<(32-p.Bits())-1)
	if p.Bits() < 31 { // the network and broadcast addresses
		low, high = low+1, high-1
	}
	return low, high, nil
}

func (s *Subnet) holds(ip string) bool {
	n, ok := parse(ip)
	low, high, err := s.bounds()
	return ok && err == nil && n >= low && n <= high
}

// Pool gives out addresses for the guests of a connection.
type Pool struct {
	DB      *pgxpool.Pool
	Proxmox *proxmox.Client
	Conn    proxmox.Connection
	// Room is asked before a card gets a new address. After an error it does not
	// get it. See walls.Room.
	Room func(ctx context.Context, subnet, ip string, card Card) error
}

// room gives an address back that others would not make room for.
func (p Pool) room(ctx context.Context, s *Subnet, ip string, card Card) error {
	if p.Room == nil {
		return nil
	}
	err := p.Room(ctx, s.ID, ip, card)
	if err != nil {
		err = errors.Join(err, Release(context.WithoutCancel(ctx), p.DB, s.ID, ip))
	}
	return err
}

// Card is a network card that needs an address.
type Card struct {
	MAC  string
	VMID *int
	Host *string
	Want string // the address it must have, or "" for any
	Of   *int   // the guest it is in, when the row must not say so
}

// Holder is the guest that a card is in, or nil when nobody knows.
func (c Card) Holder() *int {
	if c.VMID != nil {
		return c.VMID
	}
	return c.Of
}

// Reserve gives a card an address. One that has an address already keeps it,
// and created is false: that row is not the caller's to remove.
func (p Pool) Reserve(ctx context.Context, s *Subnet, card Card) (ip string, created bool, err error) {
	mac := strings.ToUpper(strings.TrimSpace(card.MAC))
	err = p.DB.QueryRow(ctx, `SELECT ip FROM vdc_ipam_allocations WHERE subnet_id = $1 AND mac = $2`, s.ID, mac).Scan(&ip)
	switch {
	case err == nil && card.Want != "" && card.Want != ip:
		return "", false, &Taken{card.Want}
	case err == nil:
		return ip, false, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return "", false, fmt.Errorf("look up an address: %w", err)
	}
	low, high, err := s.bounds()
	if err != nil {
		return "", false, err
	}
	gateway, ok := parse(s.Gateway)
	if !ok {
		return "", false, fmt.Errorf("subnet %s has an invalid gateway: %s", s.ID, s.Gateway)
	}
	used, err := p.used(ctx, s, card.Holder(), mac)
	if err != nil {
		return "", false, err
	}
	used[gateway] = true
	add := func(n uint32) error {
		_, err := p.DB.Exec(ctx, `INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid, hostname, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())`, ids.UUID(), s.vdc, s.ID, s.vnet, p.Conn.ID, address(n), int64(n), mac, card.VMID, card.Host)
		return err
	}
	if card.Want != "" {
		n, ok := parse(card.Want)
		if !ok || n < low || n > high || used[n] {
			return "", false, &Taken{card.Want}
		}
		if err := add(n); isTaken(err) {
			return "", false, &Taken{card.Want}
		} else if err != nil {
			return "", false, fmt.Errorf("store an address: %w", err)
		}
		if err := p.room(ctx, s, address(n), card); err != nil {
			return "", false, err
		}
		return address(n), true, nil
	}
	for _, server := range s.DNS { // whoever is to have one of these asks for it
		if n, ok := parse(server); ok {
			used[n] = true
		}
	}
	for range 20 { // others may take the same one meanwhile
		rows, err := p.DB.Query(ctx, `SELECT ip_int FROM vdc_ipam_allocations WHERE subnet_id = $1`, s.ID)
		if err != nil {
			return "", false, fmt.Errorf("list addresses: %w", err)
		}
		stored, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return "", false, fmt.Errorf("list addresses: %w", err)
		}
		for _, n := range stored {
			used[uint32(n)] = true
		}
		n := uint64(low)
		for n <= uint64(high) && used[uint32(n)] {
			n++
		}
		if n > uint64(high) {
			return "", false, ErrFull
		}
		if err = add(uint32(n)); err == nil {
			if err := p.room(ctx, s, address(uint32(n)), card); err != nil {
				return "", false, err
			}
			return address(uint32(n)), true, nil
		}
		if !isTaken(err) {
			return "", false, fmt.Errorf("store an address: %w", err)
		}
	}
	return "", false, errors.New("others keep taking the free addresses of the subnet")
}

func isTaken(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

// used returns the addresses that the guests of the datacenter have in their
// configuration, whether or not there is a row, and those that walls keep for a
// guest. The card itself does not count.
func (p Pool) used(ctx context.Context, s *Subnet, vmid *int, mac string) (map[uint32]bool, error) {
	pool, err := proxmox.Get[struct {
		Members []struct {
			Type, Node string
			VMID       any
		}
	}](ctx, p.Proxmox, p.Conn, "/pools/"+proxmox.Escape(s.pool))
	if err != nil {
		return nil, fmt.Errorf("cannot tell which addresses are in use: %w", err)
	}
	kept, err := Kept(ctx, p.DB, s.ID, p.Conn.ID, vmid)
	if err != nil {
		return nil, err
	}
	var (
		mu     sync.Mutex
		out    = kept
		failed error
		work   sync.WaitGroup
		free   = make(chan struct{}, 10)
	)
	for _, m := range pool.Members {
		if m.Type != "qemu" || m.Node == "" {
			continue
		}
		free <- struct{}{}
		work.Go(func() {
			defer func() { <-free }()
			config, err := proxmox.Get[map[string]any](ctx, p.Proxmox, p.Conn, "/nodes/"+proxmox.Escape(m.Node)+"/qemu/"+proxmox.Escape(loose.Text(m.VMID))+"/config")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed = fmt.Errorf("cannot tell which addresses are in use: %w", err)
				return
			}
			id, _ := loose.Whole(m.VMID)
			for slot := range slots(config) {
				c := cardAt(config, slot)
				if n, ok := parse(c.ip); ok && c.bridge == s.name && !(vmid != nil && *vmid == id && c.mac == mac) {
					out[n] = true
				}
			}
		})
	}
	work.Wait()
	return out, failed
}

// Kept returns the addresses of a subnet that walls keep for guests: those in the
// configuration of a container, and extra ones. See docs/guest-walls.md. Those of
// one guest are left out.
func Kept(ctx context.Context, db *pgxpool.Pool, subnet, connection string, but *int) (map[uint32]bool, error) {
	rows, err := db.Query(ctx, `SELECT split_part(a.address, '/', 1) FROM guest_wall_addresses a JOIN guest_walls w USING (connection_id, vmid)
		WHERE a.subnet_id = $1 AND a.address IS NOT NULL AND w.gone_at IS NULL AND NOT (a.connection_id = $2 AND a.vmid IS NOT DISTINCT FROM $3::int)`, subnet, connection, but)
	if err != nil {
		return nil, fmt.Errorf("list the addresses that walls keep: %w", err)
	}
	ips, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list the addresses that walls keep: %w", err)
	}
	out := map[uint32]bool{}
	for _, ip := range ips {
		if n, ok := parse(ip); ok {
			out[n] = true
		}
	}
	return out, nil
}

// Release removes the row of an address.
func Release(ctx context.Context, db *pgxpool.Pool, subnet, ip string) error {
	_, err := db.Exec(ctx, `DELETE FROM vdc_ipam_allocations WHERE subnet_id = $1 AND ip = $2`, subnet, ip)
	return err
}

// ReleaseGuest removes the rows of every address of a guest.
func ReleaseGuest(ctx context.Context, db *pgxpool.Pool, connection string, vmid int) error {
	_, err := db.Exec(ctx, `DELETE FROM vdc_ipam_allocations WHERE connection_id = $1 AND vmid = $2`, connection, vmid)
	return err
}

// NewMAC returns a random address in the range Proxmox uses.
func NewMAC() string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("BC:24:11:%02X:%02X:%02X", b[0], b[1], b[2])
}

var (
	cardKey = regexp.MustCompile(`^net([0-9]+)$`)
	models  = []string{"virtio", "e1000", "e1000-82540em", "e1000-82544gc", "e1000-82545em", "rtl8139", "vmxnet3"}
)

// slots returns the numbers of the network cards of a configuration.
func slots(config map[string]any) map[string]bool {
	out := map[string]bool{}
	for key := range config {
		if m := cardKey.FindStringSubmatch(key); m != nil {
			out[m[1]] = true
		}
	}
	return out
}

type nic struct{ bridge, mac, ip string }

func cardAt(config map[string]any, slot string) nic {
	n := nic{ip: StaticIP(loose.Text(config["ipconfig"+slot]))}
	n.bridge, n.mac = Line(loose.Text(config["net"+slot]))
	return n
}

// Line reads the bridge and the address of a network card, such as
// "virtio=BC:24:11:00:00:01,bridge=vmbr0" or "virtio,macaddr=...".
func Line(line string) (bridge, mac string) {
	var other string
	for part := range strings.SplitSeq(line, ",") {
		key, value, ok := strings.Cut(part, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch {
		case !ok:
		case key == "bridge":
			bridge = value
		case slices.Contains(models, key):
			mac = strings.ToUpper(value)
		case key == "macaddr":
			other = strings.ToUpper(value)
		}
	}
	if mac == "" {
		mac = other
	}
	return bridge, mac
}

// WithoutMAC takes the address out of a network card, so that Proxmox gives it
// a new one.
func WithoutMAC(line string) string {
	var out []string
	for part := range strings.SplitSeq(line, ",") {
		key, _, ok := strings.Cut(part, "=")
		key = strings.TrimSpace(key)
		switch {
		case ok && key == "macaddr":
		case ok && slices.Contains(models, key):
			out = append(out, key)
		default:
			out = append(out, part)
		}
	}
	return strings.Join(out, ",")
}

// StaticIP reads the IPv4 address of a cloud-init line such as
// "ip=10.0.0.5/24,gw=10.0.0.1", or "" when it has none.
func StaticIP(line string) string {
	for part := range strings.SplitSeq(line, ",") {
		key, value, ok := strings.Cut(part, "=")
		if !ok || strings.TrimSpace(key) != "ip" {
			continue
		}
		ip, _, _ := strings.Cut(strings.TrimSpace(value), "/")
		if _, ok := parse(ip); ok {
			return ip
		}
		return ""
	}
	return ""
}

// Sync makes the rows of a guest match a change of its configuration, which is
// before and after. before is nil for a new guest. fixes are the cloud-init
// lines to write with the change, for cards that got another address. undo puts
// the rows back when the change then fails.
func (p Pool) Sync(ctx context.Context, vmid int, host *string, before, after map[string]any) (fixes map[string]string, undo func(), err error) {
	fixes, undo = map[string]string{}, func() {}
	both := slots(before)
	maps.Copy(both, slots(after))
	if len(both) == 0 {
		return fixes, undo, nil
	}
	type row struct {
		ID, VDC, Subnet, VNet, IP, MAC string
		Number                         int64
		Host                           *string
	}
	rows, err := p.DB.Query(ctx, `SELECT id, vdc_id, subnet_id, vnet_id, ip, mac, ip_int, hostname FROM vdc_ipam_allocations WHERE connection_id = $1 AND vmid = $2`, p.Conn.ID, vmid)
	if err != nil {
		return nil, undo, fmt.Errorf("list the addresses of a guest: %w", err)
	}
	have, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return nil, undo, fmt.Errorf("list the addresses of a guest: %w", err)
	}

	var steps []func(context.Context) error
	undo = func() {
		ctx := context.WithoutCancel(ctx)
		for _, back := range slices.Backward(steps) {
			_ = back(ctx)
		}
		steps = nil
	}
	defer func() {
		if err != nil {
			undo()
		}
	}()
	release := func(s *Subnet, mac string) error {
		i := slices.IndexFunc(have, func(r row) bool { return r.Subnet == s.ID && strings.EqualFold(r.MAC, mac) })
		if i < 0 {
			return nil
		}
		if _, err := p.DB.Exec(ctx, `DELETE FROM vdc_ipam_allocations WHERE id = $1`, have[i].ID); err != nil {
			return fmt.Errorf("release an address: %w", err)
		}
		r := have[i]
		steps = append(steps, func(ctx context.Context) error {
			_, err := p.DB.Exec(ctx, `INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid, hostname, created_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now()) ON CONFLICT DO NOTHING`, ids.UUID(), r.VDC, r.Subnet, r.VNet, p.Conn.ID, r.IP, r.Number, r.MAC, vmid, r.Host)
			return err
		})
		return nil
	}

	for _, slot := range slices.SortedFunc(maps.Keys(both), func(a, b string) int { return len(a)*1000 - len(b)*1000 + strings.Compare(a, b) }) {
		old, new := cardAt(before, slot), cardAt(after, slot)
		from, err := ByBridge(ctx, p.DB, p.Conn.ID, old.bridge)
		if err != nil {
			return nil, undo, err
		}
		to, err := ByBridge(ctx, p.DB, p.Conn.ID, new.bridge)
		if err != nil {
			return nil, undo, err
		}
		same := from != nil && to != nil && from.ID == to.ID && old.mac != "" && old.mac == new.mac
		if from != nil && old.mac != "" && !same {
			if err := release(from, old.mac); err != nil {
				return nil, undo, err
			}
		}
		if to == nil || new.mac == "" {
			continue
		}
		if same && new.ip != "" && !slices.ContainsFunc(have, func(r row) bool { return strings.EqualFold(r.MAC, new.mac) && r.IP == new.ip }) {
			if err := release(to, new.mac); err != nil {
				return nil, undo, err
			}
		}
		// The address of a card that moved here belongs to its old network.
		want := new.ip
		if !to.holds(want) {
			want = ""
		}
		ip, created, err := p.Reserve(ctx, to, Card{MAC: new.mac, VMID: &vmid, Host: host, Want: want})
		if err != nil {
			return nil, undo, err
		}
		if created {
			steps = append(steps, func(ctx context.Context) error { return Release(ctx, p.DB, to.ID, ip) })
		}
		if ip != new.ip {
			fixes["ipconfig"+slot] = to.Config(ip)
		}
	}
	return fixes, undo, nil
}
