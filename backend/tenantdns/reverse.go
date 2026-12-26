package tenantdns

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

// A tenant can name a public address that it has, in the zones that the provider lists for
// that. The name has to lead to the address already, or an address could call itself a
// bank. The name follows the address like any other record: it goes when that goes.

const underReverse = ".in-addr.arpa"

// reverseZone reads the name of a zone for whole networks of IPv4 addresses: /24, /16 or /8.
func reverseZone(name string) (string, error) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	numbers, ok := strings.CutSuffix(name, underReverse)
	parts := strings.Split(numbers, ".")
	if !ok || len(parts) > 3 {
		return "", errNoName
	}
	for _, p := range parts {
		if n, err := strconv.ParseUint(p, 10, 8); err != nil || strconv.FormatUint(n, 10) != p {
			return "", errNoName
		}
	}
	return name, nil
}

// reverseName is where the name of an IPv4 address stands.
func reverseName(a netip.Addr) string {
	b := a.As4()
	return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0]) + underReverse
}

// checkReverse refuses reverse zones of a server that would give an address two places, or
// that leave names of tenants behind. Its transaction is alone.
func (s server) checkReverse(ctx context.Context, tx pgx.Tx) error {
	all, err := servers(ctx, tx, `WHERE id <> $1`, s.ID)
	if err != nil {
		return err
	}
	for i, z := range s.ReverseZones {
		if slices.ContainsFunc(s.ReverseZones[:i], func(o string) bool { return related(z, o) }) {
			return bad("%s and another zone in the list have the same addresses", z)
		}
		for _, other := range all {
			if slices.ContainsFunc(other.ReverseZones, func(o string) bool { return related(z, o) }) {
				return conflict("The DNS server %s has the names of the addresses in %s already", other.Name, z)
			}
		}
	}
	return s.keepsNames(ctx, tx, s.ReverseZones)
}

// keepsNames refuses while tenants have names on the server that are not in some zones.
func (s server) keepsNames(ctx context.Context, tx pgx.Tx, in []string) error {
	left, err := links(ctx, tx, `server_id = $1 AND zone_id IS NULL AND reverse_zone <> ALL($2)`, s.ID, in)
	if err != nil || len(left) == 0 {
		return err
	}
	return conflict("Tenants have set %d names of addresses there, such as that of %s. Delete them first.", len(left), left[0].Name)
}

var errNoReverse = coded(http.StatusConflict, "DNS_NO_REVERSE", "The provider has not opened names for this address. Ask the provider.")

// named is a request about the name of one address of a vDC.
type named struct {
	desk
	address netip.Addr
	id      string // of the address
	server  server
	client  *client
	zone    string
	record  string
}

// onName checks that the vDC has the address of the path. What it does not have looks like
// what is not there.
func onName(permission string, do func(named) error) func(*api.Call) error {
	return at(permission, func(d desk) error {
		n := named{desk: d}
		var err error
		if n.address, err = netip.ParseAddr(d.Param("address")); err != nil {
			return missing("public address")
		}
		if n.id, err = held.IDOf(d.Context(), d.DB, d.place.ID, n.address); err != nil {
			return err
		}
		if n.id == "" {
			return missing("public address")
		}
		if !n.address.Is4() {
			return errNoReverse
		}
		n.record = reverseName(n.address)
		all, err := servers(d.Context(), d.DB, ``)
		if err != nil {
			return err
		}
		for _, s := range all {
			if i := slices.IndexFunc(s.ReverseZones, func(z string) bool { return within(n.record, z) }); i >= 0 {
				n.server, n.zone = s, s.ReverseZones[i]
			}
		}
		if n.zone == "" {
			return errNoReverse
		}
		if n.client, err = n.server.client(d.Kit); err != nil {
			return err
		}
		return do(n)
	})
}

// shownName is the name of an address, for people.
type shownName struct {
	Address string   `json:"address"`
	Record  string   `json:"record"`
	Names   []string `json:"names"` // a provider can have written several
	// State is empty when the name was not set here, and otherwise that of what follows.
	State  string `json:"state"`
	Paused bool   `json:"paused"`
	Seen   string `json:"seen"`
}

// read returns the name as it is, and our row about it.
func (n named) read() (rrset, *link, error) {
	there, err := n.client.zone(n.Context(), n.zone)
	if err != nil {
		return rrset{}, nil, n.away(n.server, err)
	}
	if there == nil {
		n.Log.Warn("a zone for the names of addresses is not on its DNS server", "zone", n.zone, "server", n.server.Name)
		return rrset{}, nil, errNoReverse
	}
	l, err := n.link()
	return there.set(n.record, "PTR"), l, err
}

// link returns our row, or nil. One of an earlier holder is only there until its name is
// gone.
func (n named) link() (*link, error) {
	found, err := links(n.Context(), n.DB, `zone_id IS NULL AND name = $1 AND kind = $2 AND target = $3`, n.record, PublicIP, n.id)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

func (n named) shown(now rrset, l *link) shownName {
	out := shownName{Address: n.address.String(), Record: n.record, Names: []string{}, Paused: n.server.Paused, Seen: now.seen()}
	for _, c := range now.Records {
		if !c.Disabled {
			out.Names = append(out.Names, canon(c.Content))
		}
	}
	slices.Sort(out.Names)
	if l != nil {
		out.State = l.state(now, true)
	}
	return out
}

func (n named) answer(now rrset) error {
	l, err := n.link()
	if err != nil {
		return err
	}
	return n.JSON(http.StatusOK, n.shown(now, l))
}

func showName(n named) error {
	now, l, err := n.read()
	if err != nil {
		return err
	}
	return n.JSON(http.StatusOK, n.shown(now, l))
}

// begin waits for the turn of a change, and compares the name with what the caller has
// seen. Call end when the change is over.
func (n *named) begin(seen string) (p pen, before rrset, l *link, end func(), err error) {
	turn := link{Reverse: n.zone}.turnOf()
	w := workshopOf(n.Kit)
	over := w.turn(turn)
	defer func() {
		if err != nil {
			over()
		}
	}()
	// The provider may have paused the server while others had their turn.
	if n.server, err = serverByID(n.Context(), n.DB, n.server.ID); err != nil {
		return p, before, nil, nil, err
	}
	if n.server.Paused {
		return p, before, nil, nil, errPaused
	}
	p = pen{n.Kit, n.server, n.client, n.zone, turn + " " + n.record}
	if w.isUnsure(p.place) {
		return p, before, nil, nil, errBusy
	}
	if before, l, err = n.read(); err != nil {
		return p, before, nil, nil, err
	}
	if seen != before.seen() {
		return p, before, nil, nil, &api.Refusal{Status: http.StatusConflict, Body: map[string]any{
			"error": "The name is not as you have seen it. Look at it again before you change it.", "code": "LOOK_FIRST", "set": n.shown(before, l)}}
	}
	return p, before, l, over, nil
}

func setName(n named) error {
	var in struct{ Name, Seen string }
	if err := read(n.Call, &in); err != nil {
		return err
	}
	host, err := ascii(in.Name)
	if err != nil {
		return bad("%q is not the whole name of a server, such as mail.example.org", in.Name)
	}
	if !n.leads(host) {
		return coded(http.StatusConflict, "DNS_NOT_POINTING", "The name "+host+" does not lead to "+n.address.String()+". Make an A record for it first. Others can take a while to see a new one.")
	}
	p, before, _, end, err := n.begin(in.Seen)
	if err != nil {
		return err
	}
	defer end()
	l := link{ID: ids.UUID(), Server: n.server.ID, Reverse: n.zone, VDC: n.place.ID, Name: n.record, Type: "PTR", Kind: PublicIP, Target: n.id, Content: host + ".", Seen: before.seen(),
		TTL: min(max(cmp.Or(before.TTL, usualRecordTTL), n.server.TTL.Least), n.server.TTL.Most)}
	want := l.wanted(before, &n.address)
	var earlier *link // also that of a holder before, whose name still has to go
	if err := n.Tx(func(tx pgx.Tx) (err error) {
		// The provider may have closed the zone meanwhile, and nobody gives the address back
		// until the row is there.
		if err := alone(n.Context(), tx); err != nil {
			return err
		}
		if s, err := serverByID(n.Context(), tx, n.server.ID); err != nil {
			return err
		} else if !slices.Contains(s.ReverseZones, n.zone) {
			return errNoReverse
		}
		if at, _, err := held.Find(n.Context(), tx, n.place.ID, n.id); err != nil {
			return err
		} else if at == nil {
			return missing("public address")
		}
		earlier, err = l.wish(n.Context(), tx, want)
		return err
	}); err != nil {
		return err
	}
	now, err := l.write(n.Context(), p, before, want, earlier)
	if err != nil {
		return err
	}
	n.note(before, now)
	return n.answer(now)
}

func removeName(n named) error {
	p, before, l, end, err := n.begin(n.R.URL.Query().Get("seen"))
	if err != nil {
		return err
	}
	defer end()
	if l == nil {
		if before.isOn() {
			return coded(http.StatusConflict, "DNS_NOT_WRITABLE", "This name was not set here. The provider looks after it.")
		}
		return n.answer(before)
	}
	now, err := p.put(n.Context(), before, l.wanted(before, nil))
	if err != nil {
		return err
	}
	if _, err := n.DB.Exec(context.WithoutCancel(n.Context()), `DELETE FROM dns_links WHERE id = $1`, l.ID); err != nil {
		return err
	}
	n.note(before, now)
	return n.answer(now)
}

// leads reports whether a host has the address, as our own resolver says. Whoever gets a
// name past it has won little: a mail server looks for itself whether the name leads back.
func (n named) leads(host string) bool {
	defer n.looking()()
	ctx, stop := context.WithTimeout(n.Context(), mostTime)
	defer stop()
	found, err := NamesOf(n.Kit).LookupHost(ctx, host)
	return err == nil && slices.ContainsFunc(found, func(a netip.Addr) bool { return a.Unmap() == n.address })
}

func (n named) note(before, after rrset) {
	z := zone{Name: n.zone, VDC: n.place.ID}
	if err := n.Audit.RecordFor(n.Context(), n.DB, n.place.Tenant, z.setEntry(before, after, map[string]any{"address": n.address.String()})); err != nil {
		n.Log.Error("cannot write the audit row of the name of an address", "address", n.address, "error", err)
	}
}

// lookForReverse tests the zones for the names of addresses.
func (s server) lookForReverse(ctx context.Context, cl *client, there []remote, add adds) {
	for _, z := range s.ReverseZones {
		id := "reverse:" + z
		full, err := cl.zone(ctx, z)
		below := slices.IndexFunc(there, func(r remote) bool { return r.Name != z && within(r.Name, z) })
		switch {
		case err != nil:
			add(id, "error", "%s", err)
		case full == nil:
			add(id, "error", "%s is not on the server, so nobody can name an address in it", z)
		case isCopy(*full):
			add(id, "error", "%s is a copy of a zone on another server, so nothing can be written there", z)
		case below >= 0:
			add(id, "warn", "%s is on the server too. Nobody sees the names in it that are written into %s", there[below].Name, z)
		case full.SOAEdit == "":
			add(id, "warn", "The serial of %s does not grow with a change, so other name servers may never fetch one. Set soa_edit_api for it, such as to DEFAULT", z)
		default:
			add(id, "ok", "Tenants can name their addresses in %s", z)
		}
	}
}
