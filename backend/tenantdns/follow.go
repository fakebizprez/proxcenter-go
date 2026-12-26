package tenantdns

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

// A set of records can follow something with an address: it changes with it, and goes when
// that goes. The wish is stored before anything is written, so the job finishes what was
// interrupted. Only what we wrote, or were about to write, is changed or taken out, and
// only while the set still is exactly that. Otherwise a person decides.

// PublicIP is the kind of a public address.
const PublicIP = "public-ip"

// Source is a kind of thing with an address that records can follow.
type Source struct {
	Kind string // such as "public-ip". It is stored, so it never changes.
	// Find returns the address of one that a vDC has, and what to call it, or nil when it is
	// gone. In a transaction it locks the row, so that the thing stays until that ends.
	Find func(ctx context.Context, db authz.Querier, vdc, id string) (*netip.Addr, string, error)
}

// follower has the kinds, and hears when something changed.
type follower struct {
	sources map[string]Source
	rings   chan struct{}
}

func followerOf(k *api.Kit) *follower {
	return api.Shared(k, func() *follower { return &follower{map[string]Source{}, make(chan struct{}, 1)} })
}

// Follow adds a kind. Call it while the routes are registered.
func Follow(k *api.Kit, s Source) { followerOf(k).sources[s.Kind] = s }

// Changed says that something has another address, or is gone. It belongs into the
// transaction in which that happens, and asks no DNS server.
func Changed(ctx context.Context, tx pgx.Tx, kind, id string) error {
	if _, err := tx.Exec(ctx, `UPDATE dns_links SET asked = asked + 1 WHERE kind = $1 AND target = $2`, kind, id); err != nil {
		return fmt.Errorf("tell the DNS records that an address changed: %w", err)
	}
	return nil
}

// Settle has the job write at once what Changed said. Call it after the transaction. It
// does not wait, and without it the job does the same within a minute.
func Settle(k *api.Kit) {
	select {
	case followerOf(k).rings <- struct{}{}:
	default: // it has heard it already
	}
}

// link is a row about a set that follows something.
type link struct {
	ID      string  `db:"id"`
	Server  string  `db:"server_id"`
	Zone    *string `db:"zone_id"`      // of a tenant, or
	Reverse string  `db:"reverse_zone"` // one of the provider
	VDC     string  `db:"vdc_id"`
	Name    string  `db:"name"`
	Type    string  `db:"type"`
	Kind    string  `db:"kind"`
	Target  string  `db:"target"`
	Content string  `db:"content"` // in the place of the address
	TTL     int     `db:"ttl"`
	Seen    string  `db:"seen"`    // the set that may be changed
	Writing string  `db:"writing"` // and the one that was about to take its place, until that is sure
	Asked   int     `db:"asked"`
	Done    int     `db:"done"`
}

func links(ctx context.Context, db authz.Querier, where string, args ...any) ([]link, error) {
	rows, err := db.Query(ctx, `SELECT id, server_id, zone_id, reverse_zone, vdc_id, name, type, kind, target, content, ttl, seen, writing, asked, done FROM dns_links WHERE `+where+` ORDER BY name, type, id`, args...)
	if err != nil {
		return nil, fmt.Errorf("read what the DNS records follow: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByName[link])
	if err != nil {
		return nil, fmt.Errorf("read what the DNS records follow: %w", err)
	}
	return all, nil
}

func (l link) isDue() bool { return l.Asked > l.Done }

// isOurs reports whether a set may be changed: it is as it was before our last write, or as
// that left it.
func (l link) isOurs(now rrset) bool {
	is := now.seen()
	return is == l.Seen || is == l.Writing
}

// target returns the address of what is followed, or nil when that is gone.
func (l link) target(ctx context.Context, k *api.Kit, db authz.Querier) (*netip.Addr, string, error) {
	s, known := followerOf(k).sources[l.Kind]
	if !known {
		return nil, "", fmt.Errorf("nobody knows what a %q is that a DNS record follows", l.Kind)
	}
	return s.Find(ctx, db, l.VDC, l.Target)
}

const followsWords = "ProxCenter keeps these records right by itself. Let go of what they follow before you change them."

// followed is what a set follows, for people.
type followed struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address"`
	State   string `json:"state"`
}

// The states of a set that follows something.
const (
	isRight  = "ok"
	isDue    = "due"     // it is written as soon as the DNS server takes it
	isByHand = "changed" // somebody changed the set, so a person decides
	isGone   = "gone"    // what it follows, and nobody told us, such as after an import
)

func (l link) state(now rrset, there bool) string {
	switch {
	case l.isDue():
		return isDue
	case !l.isOurs(now):
		return isByHand
	case !there:
		return isGone
	}
	return isRight
}

func (l link) shown(ctx context.Context, k *api.Kit, now rrset) (*followed, error) {
	at, name, err := l.target(ctx, k, k.DB)
	if err != nil {
		return nil, err
	}
	out := &followed{Kind: l.Kind, ID: l.Target, Name: name, State: l.state(now, at != nil)}
	if at != nil {
		out.Address = at.String()
	}
	return out, nil
}

// follow has a set follow something from now on. That replaces the records that are on.
func (d desk) follow(z zone, seen string, ttl int, kind, id string) error {
	if _, known := followerOf(d.Kit).sources[kind]; !known {
		return bad("Records cannot follow a %q", kind)
	}
	e, end, err := d.begin(z, seen, true)
	if err != nil {
		return err
	}
	defer end()
	if e.before.Type != "A" && e.before.Type != "AAAA" {
		return bad("Only records of the types A and AAAA can follow an address")
	}
	// People and agents know an address better than its id.
	if a, err := netip.ParseAddr(id); kind == PublicIP && err == nil {
		if id, err = held.IDOf(d.Context(), d.DB, z.VDC, a); err != nil {
			return err
		}
	}
	l := link{ID: ids.UUID(), Server: z.Server, Zone: &z.ID, VDC: z.VDC, Name: canon(e.before.Name), Type: e.before.Type, Kind: kind, Target: id, Seen: e.before.seen()}
	var (
		want    rrset
		earlier *link
	)
	if err := d.Tx(func(tx pgx.Tx) error {
		at, _, err := l.target(d.Context(), d.Kit, tx)
		if err != nil {
			return err
		}
		if at == nil {
			return bad("This virtual datacenter does not have what these records shall follow")
		}
		if want, err = e.wanted(ttl, []string{at.String()}); err != nil {
			return err
		}
		l.TTL = want.TTL
		earlier, err = l.wish(d.Context(), tx, want)
		return err
	}); err != nil {
		return err
	}
	now, err := l.write(d.Context(), e.pen, e.before, want, earlier)
	if err != nil {
		return err
	}
	shown, err := d.single(e.zone, now)
	if err != nil {
		return err
	}
	e.record(now, map[string]any{"follows": shown.Follows})
	return d.JSON(http.StatusOK, shown)
}

// wish stores a link before its set is written, and returns the one whose place it took, or
// nil. Only who has the turn may call it, so nobody else replaces that meanwhile.
func (l *link) wish(ctx context.Context, tx pgx.Tx, want rrset) (earlier *link, err error) {
	l.Writing = want.seen()
	place, where, args := `("zone_id", "name", "type")`, `zone_id = $1 AND name = $2 AND type = $3`, []any{l.Zone, l.Name, l.Type}
	if l.Zone == nil {
		place, where, args = `("name") WHERE "zone_id" IS NULL`, `zone_id IS NULL AND name = $1`, []any{l.Name}
	}
	before, err := links(ctx, tx, where, args...)
	if err != nil {
		return nil, err
	}
	if len(before) > 0 {
		earlier = &before[0]
	}
	err = tx.QueryRow(ctx, `INSERT INTO dns_links AS l (id, server_id, zone_id, reverse_zone, vdc_id, name, type, kind, target, content, ttl, seen, writing, asked, done, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 1, 0, $14)
		ON CONFLICT `+place+` DO UPDATE SET server_id = excluded.server_id, reverse_zone = excluded.reverse_zone, vdc_id = excluded.vdc_id, kind = excluded.kind, target = excluded.target, content = excluded.content, ttl = excluded.ttl, seen = excluded.seen, writing = excluded.writing, asked = l.asked + 1 RETURNING l.id, l.asked`,
		l.ID, l.Server, l.Zone, l.Reverse, l.VDC, l.Name, l.Type, l.Kind, l.Target, l.Content, l.TTL, l.Seen, l.Writing, now()).Scan(&l.ID, &l.Asked)
	if err != nil {
		return nil, fmt.Errorf("store what a DNS record follows: %w", err)
	}
	return earlier, nil
}

// write writes the set of a link that was just stored. When it surely was not written, the
// link before comes back. When nobody knows, the job looks again.
func (l link) write(ctx context.Context, p pen, before, want rrset, earlier *link) (rrset, error) {
	after, err := p.put(ctx, before, want)
	ctx = context.WithoutCancel(ctx)
	if err == nil {
		return after, l.finish(ctx, p.kit, want, false)
	}
	if err != errUnsure {
		if undone := l.takeBack(ctx, p.kit, earlier); undone != nil {
			return before, undone
		}
	}
	return before, err
}

// takeBack puts the link before in the place of one that did not work, or nothing.
func (l link) takeBack(ctx context.Context, k *api.Kit, earlier *link) (err error) {
	if earlier == nil {
		_, err = k.DB.Exec(ctx, `DELETE FROM dns_links WHERE id = $1`, l.ID)
	} else {
		// What it follows may have changed meanwhile, so the job looks.
		_, err = k.DB.Exec(ctx, `UPDATE dns_links SET server_id = $2, reverse_zone = $3, vdc_id = $4, kind = $5, target = $6, content = $7, ttl = $8, seen = $9, writing = $10, asked = asked + 1 WHERE id = $1`,
			l.ID, earlier.Server, earlier.Reverse, earlier.VDC, earlier.Kind, earlier.Target, earlier.Content, earlier.TTL, earlier.Seen, earlier.Writing)
	}
	if err != nil {
		return fmt.Errorf("take back what a DNS record follows: %w", err)
	}
	return nil
}

// finish writes down how far a link has followed, and forgets it when nothing is left to
// follow. What was asked meanwhile stays due.
func (l link) finish(ctx context.Context, k *api.Kit, now rrset, gone bool) error {
	sql, args := `UPDATE dns_links SET seen = $3, writing = '', done = $2 WHERE id = $1`, []any{l.ID, l.Asked, now.seen()}
	if gone {
		sql, args = `DELETE FROM dns_links WHERE id = $1 AND asked = $2`, args[:2]
	}
	if _, err := k.DB.Exec(ctx, sql, args...); err != nil {
		return fmt.Errorf("store that a DNS record has followed: %w", err)
	}
	return nil
}

// letGo ends that a set follows something. The set stays as it is.
func (d desk) letGo(z zone, seen string) error {
	e, end, err := d.begin(z, seen, true)
	if err != nil {
		return err
	}
	defer end()
	if e.link != nil {
		if _, err := d.DB.Exec(d.Context(), `DELETE FROM dns_links WHERE id = $1`, e.link.ID); err != nil {
			return err
		}
		e.record(e.before, map[string]any{"letGo": e.link.Kind + " " + e.link.Target})
	}
	return d.answerSet(e.zone, e.before)
}

// wanted is the set as it shall be now. Without an address only what the provider switched
// off stays.
func (l link) wanted(before rrset, at *netip.Addr) rrset {
	out := rrset{Name: before.Name, Type: before.Type, TTL: l.TTL}
	if at == nil {
		out.TTL = before.TTL
	} else if l.Content != "" {
		out.Records = []record{{Content: l.Content}}
	} else {
		out.Records = []record{{Content: at.String()}}
	}
	for _, c := range before.Records {
		if c.Disabled && !slices.ContainsFunc(out.Records, func(o record) bool { return o.Content == c.Content }) {
			out.Records = append(out.Records, c)
		}
	}
	return out
}

// follows writes the sets of a server that are due, unless it is paused.
func follows(ctx context.Context, k *api.Kit, s server) error {
	if s.Paused {
		return nil
	}
	if err := s.findLeft(ctx, k); err != nil {
		return err
	}
	due, err := links(ctx, k.DB, `server_id = $1 AND asked > done`, s.ID)
	if err != nil {
		return err
	}
	for _, l := range due {
		if err := l.tend(ctx, k); err == errAway || err == errPaused {
			return nil // nor are the others written
		} else if err != nil {
			k.Log.Warn("a DNS record cannot follow", "name", l.Name, "type", l.Type, "kind", l.Kind, "error", err)
		}
	}
	return nil
}

// findLeft makes the names due whose address nobody has any more though nobody said so, as
// after an import. For a record that follows an address a person decides then. Here there is
// none: the holder before does not see the address, and the next one did not set the name.
func (s server) findLeft(ctx context.Context, k *api.Kit) error {
	names, err := links(ctx, k.DB, `server_id = $1 AND zone_id IS NULL AND asked = done`, s.ID)
	if err != nil || len(names) == 0 {
		return err
	}
	targets := []string{}
	for _, l := range names {
		targets = append(targets, l.Target)
	}
	gone, err := held.Gone(ctx, k.DB, targets)
	if err != nil || len(gone) == 0 {
		return err
	}
	_, err = k.DB.Exec(ctx, `UPDATE dns_links SET asked = asked + 1 WHERE zone_id IS NULL AND kind = $1 AND target = ANY($2) AND asked = done`, PublicIP, gone)
	return err
}

// turnOf is whose turn a change of the set waits for.
func (l link) turnOf() string {
	if l.Zone != nil {
		return *l.Zone
	}
	return "reverse " + l.Reverse
}

func (l link) tend(ctx context.Context, k *api.Kit) error {
	w := workshopOf(k)
	defer w.turn(l.turnOf())()
	// The provider may have paused or changed the server since the round began.
	s, err := serverByID(ctx, k.DB, l.Server)
	if err != nil {
		return err
	}
	if s.Paused {
		return errPaused
	}
	c, err := s.client(k)
	if err != nil {
		return err
	}
	p := pen{k, s, c, l.Reverse, l.turnOf() + " " + l.Name}
	if w.isUnsure(p.place) {
		return nil
	}
	// Somebody may have had the turn before.
	now, err := links(ctx, k.DB, `id = $1 AND asked > done`, l.ID)
	if err != nil || len(now) == 0 {
		return err
	}
	l = now[0]
	there, z, err := l.open(ctx, k, c, s)
	if err != nil || there == nil {
		return err
	}
	p.at = there.Name
	before := there.set(l.Name, l.Type)
	at, _, err := l.target(ctx, k, k.DB)
	if err != nil {
		return err
	}
	want, after := l.wanted(before, at), before
	if want.seen() != before.seen() {
		if !l.isOurs(before) {
			return l.leave(ctx, k, at == nil)
		}
		if tag, err := k.DB.Exec(ctx, `UPDATE dns_links SET seen = $2, writing = $3 WHERE id = $1`, l.ID, before.seen(), want.seen()); err != nil || tag.RowsAffected() == 0 {
			return err
		}
		if after, err = p.put(ctx, before, want); err != nil {
			return err
		}
		if err := l.told(ctx, k, z, before, after); err != nil {
			k.Log.Error("cannot write the audit row of a DNS record", "zone", z.Name, "error", err)
		}
	}
	return l.finish(ctx, k, want, at == nil)
}

// leave gives up a set that somebody has changed. In a zone of the provider that was the
// provider, and nobody has to decide anything when the address is gone.
func (l link) leave(ctx context.Context, k *api.Kit, gone bool) error {
	sql := `UPDATE dns_links SET done = $2 WHERE id = $1`
	if gone && l.Zone == nil {
		sql = `DELETE FROM dns_links WHERE id = $1 AND asked = $2`
	}
	_, err := k.DB.Exec(ctx, sql, l.ID, l.Asked)
	return err
}

// open reads the zone of a link. It returns nil when nothing can be written there now.
func (l link) open(ctx context.Context, k *api.Kit, c *client, s server) (*remote, zone, error) {
	z := zone{Name: l.Reverse, VDC: l.VDC}
	if l.Zone != nil {
		found, err := zones(ctx, k.DB, `id = $1 AND state = 'active' AND problem NOT IN ($2, $3)`, *l.Zone, zoneMissing, zoneForeign)
		if err != nil || len(found) == 0 {
			return nil, z, err
		}
		z = found[0]
	}
	there, err := c.zone(ctx, z.Name)
	if err != nil {
		return nil, z, away(k, s, err)
	}
	if l.Zone == nil {
		if there == nil {
			err = errors.New("the zone " + z.Name + " is not on the DNS server")
		}
		return there, z, err
	}
	if problem := z.compare(there); problem != "" {
		return nil, z, setProblem(ctx, k, z, problem)
	}
	return there, z, nil
}

// told writes into the log of the tenant what the job did.
func (l link) told(ctx context.Context, k *api.Kit, z zone, before, after rrset) error {
	entry := z.setEntry(before, after, map[string]any{"follows": map[string]string{"kind": l.Kind, "id": l.Target}})
	var tenant string
	// The name of an address can outlive its vDC for a moment.
	if err := k.DB.QueryRow(ctx, `SELECT coalesce((SELECT tenant_id FROM vdcs WHERE id = $1), $2)`, l.VDC, authz.DefaultTenant).Scan(&tenant); err != nil {
		return err
	}
	return k.Audit.RecordFor(ctx, k.DB, tenant, entry)
}
