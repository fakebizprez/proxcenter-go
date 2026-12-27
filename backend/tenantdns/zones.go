package tenantdns

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/net/idna"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/database"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// The permissions of a tenant.
const (
	view   = "dns.view"
	manage = "dns.manage"
)

// The states of a zone.
const (
	waiting  = "waiting"  // nothing is in PowerDNS yet
	making   = "making"   // the request went out
	active   = "active"   // the zone is there
	removing = "removing" // the deletion went out
)

// Why a vDC has a zone.
const (
	byProof    = "proof"
	byParent   = "parent" // below a parent domain
	byProvider = "provider"
)

const (
	proofLasts  = 7 * 24 * time.Hour
	mostWaiting = 10
	betweenAsks = 10 * time.Second
	// mayArrive is how long a request without an answer may still be under way.
	mayArrive = 2 * time.Minute
)

// zone is a row, and a zone in PowerDNS once it is active.
type zone struct {
	ID      string    `db:"id"`
	Server  string    `db:"server_id"`
	VDC     string    `db:"vdc_id"`
	Name    string    `db:"name"`
	Mark    string    `db:"mark"`
	State   string    `db:"state"`
	Basis   string    `db:"basis"`
	Proof   string    `db:"proof"`
	Until   web.Time  `db:"until"`
	SentAt  *web.Time `db:"sent_at"`
	Problem string    `db:"problem"`
	Created web.Time  `db:"created_at"`
}

const zoneColumns = `id, server_id, vdc_id, name, mark, state, basis, proof, until, sent_at, problem, created_at`

func zones(ctx context.Context, db authz.Querier, where string, args ...any) ([]zone, error) {
	rows, err := db.Query(ctx, `SELECT `+zoneColumns+` FROM dns_zones WHERE `+where+` ORDER BY name, id`, args...)
	if err != nil {
		return nil, fmt.Errorf("read the DNS zones: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByName[zone])
	if err != nil {
		return nil, fmt.Errorf("read the DNS zones: %w", err)
	}
	return all, nil
}

// What can be wrong with a zone.
const (
	zoneMissing = "DNS_ZONE_MISSING"
	zoneForeign = "DNS_ZONE_FOREIGN"
	notMade     = "DNS_NOT_MADE"
	notRemoved  = "DNS_NOT_REMOVED"
	nameTaken   = "DNS_NAME_TAKEN"
)

var problems = map[string]string{
	zoneMissing: "The zone is not on the DNS server any more. Deleting it here takes only the entry away.",
	zoneForeign: "Somebody replaced this zone on the DNS server by another one. It is neither shown nor changed here. Ask the provider.",
	notMade:     "The zone could not be made. Try again.",
	notRemoved:  "The zone was not deleted. Try again.",
	nameTaken:   "This name cannot be used here.",
}

// coded is a refusal that a program can tell apart.
func coded(status int, code, text string) error {
	return &api.Refusal{Status: status, Body: map[string]any{"error": text, "code": code}}
}

// The refusals that say nothing about others.
var (
	errTaken  = coded(http.StatusConflict, nameTaken, problems[nameTaken])
	errPaused = coded(http.StatusConflict, "DNS_PAUSED", "The provider has paused the DNS server. Nothing can be changed at the moment.")
	errUnsure = coded(http.StatusBadGateway, "DNS_NOT_SURE", "The DNS server gave no answer, so nobody knows yet whether this was done. Look again in two minutes.")
	errAway   = coded(http.StatusBadGateway, "DNS_NO_ANSWER", "The DNS server does not answer. Nothing was changed.")
	errBusy   = coded(http.StatusConflict, "DNS_BUSY", "Work on this zone still goes on. Look again in two minutes.")
)

// desk is a request about the zones of one vDC.
type desk struct {
	*api.Call
	place vdc.Place
	// tells says that the caller is the provider and may hear why a name cannot be
	// had.
	tells bool
}

// at checks the permission on the vDC of the path.
func at(permission string, do func(desk) error) func(*api.Call) error {
	return func(c *api.Call) error {
		p, err := vdc.May(c, permission, c.Param("id"))
		if err != nil {
			return err
		}
		return do(desk{Call: c, place: p})
	}
}

// on is at for one zone of the vDC.
func on(permission string, do func(desk, zone) error) func(*api.Call) error {
	return at(permission, func(d desk) error {
		found, err := zones(d.Context(), d.DB, `id = $1 AND vdc_id = $2`, d.Param("zoneId"), d.place.ID)
		if err != nil {
			return err
		}
		if len(found) == 0 {
			return missing("DNS zone")
		}
		return do(d, found[0])
	})
}

// permit is what the provider lets a vDC do.
type permit struct {
	server
	most, used int
	parents    []string // those that count now
}

// permitOf returns nil when the vDC may not use a DNS server.
func permitOf(ctx context.Context, k *api.Kit, db authz.Querier, of string) (*permit, error) {
	all, err := grants(ctx, db, `WHERE g.vdc_id = $1`, of)
	if err != nil || len(all) == 0 {
		return nil, err
	}
	s, err := serverByID(ctx, db, all[0].Server)
	if err != nil {
		return nil, err
	}
	usable := s.usable(k)
	return &permit{s, all[0].Most, all[0].Used, slices.DeleteFunc(slices.Clone(all[0].Parents), func(p string) bool { return !slices.Contains(usable, p) })}, nil
}

func (d desk) permit() (*permit, error) {
	p, err := permitOf(d.Context(), d.Kit, d.DB, d.place.ID)
	if err == nil && p == nil {
		err = coded(http.StatusConflict, "DNS_NOT_ALLOWED", "This virtual datacenter has no DNS server. Ask the provider.")
	}
	return p, err
}

// parentOf returns the parent domain right above a name, or "".
func (p *permit) parentOf(name string) string {
	if _, above, _ := strings.Cut(name, "."); slices.Contains(p.parents, above) {
		return above
	}
	return ""
}

type shownProblem struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

func shownZone(z zone, on server) map[string]any {
	out := map[string]any{"id": z.ID, "name": z.Name, "unicode": z.Name, "state": z.State, "basis": z.Basis, "proof": nil, "problem": nil, "nameServers": on.NameServers, "paused": on.Paused, "createdAt": z.Created}
	if u, err := idna.Lookup.ToUnicode(z.Name); err == nil {
		out["unicode"] = u
	}
	if z.State == waiting && z.Basis == byProof {
		out["proof"] = map[string]any{"record": challenge + z.Name, "value": z.Proof, "until": z.Until}
	}
	if z.Problem != "" {
		out["problem"] = shownProblem{z.Problem, problems[z.Problem]}
	}
	return out
}

// answer shows a zone as it is now.
func (d desk) answer(status int, id string) error {
	all, err := zones(d.Context(), d.DB, `id = $1`, id)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return missing("DNS zone")
	}
	s, err := serverByID(d.Context(), d.DB, all[0].Server)
	if err != nil {
		return err
	}
	return d.JSON(status, shownZone(all[0], s))
}

func listZones(d desk) error {
	type hold struct {
		Name  string   `json:"name"`
		Until web.Time `json:"until"`
	}
	out := struct {
		Most        int              `json:"most"`
		Used        int              `json:"used"`
		Held        []hold           `json:"held"`
		Parents     []string         `json:"parents"`
		NameServers []string         `json:"nameServers"`
		Paused      bool             `json:"paused"`
		Zones       []map[string]any `json:"zones"`
	}{Held: []hold{}, Parents: []string{}, NameServers: []string{}, Zones: []map[string]any{}}
	p, err := permitOf(d.Context(), d.Kit, d.DB, d.place.ID)
	if err != nil {
		return err
	}
	if p == nil {
		return d.JSON(http.StatusOK, out)
	}
	out.Most, out.Used, out.Parents, out.NameServers, out.Paused = p.most, p.used, p.parents, p.NameServers, p.Paused
	rows, err := d.DB.Query(d.Context(), `SELECT f.name, f.until FROM dns_freed f WHERE f.vdc_id = $1 AND f.until > $2 AND NOT EXISTS (SELECT FROM dns_zones z WHERE z.name = f.name AND z.state <> 'waiting') ORDER BY f.name`, d.place.ID, now())
	if err == nil {
		out.Held, err = pgx.CollectRows(rows, pgx.RowToStructByPos[hold])
	}
	if err != nil {
		return fmt.Errorf("read the names that are held: %w", err)
	}
	all, err := zones(d.Context(), d.DB, `vdc_id = $1`, d.place.ID)
	if err != nil {
		return err
	}
	for _, z := range all {
		out.Zones = append(out.Zones, shownZone(z, p.server))
	}
	return d.JSON(http.StatusOK, out)
}

func showZone(d desk, z zone) error { return d.answer(http.StatusOK, z.ID) }

// newMark returns a mark for a zone. The field for it in PowerDNS may have only 40
// characters.
func newMark() string {
	var b [12]byte
	_, _ = rand.Read(b[:]) // never fails
	return markStart + hex.EncodeToString(b[:])
}

// markStart begins the mark of every zone of ProxCenter, also of another one.
const markStart = "pxc-"

func newProof() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return "proxcenter-verification=" + hex.EncodeToString(b[:])
}

func (d desk) newZone(p *permit, name, basis string) zone {
	z := zone{ID: ids.UUID(), Server: p.server.ID, VDC: d.place.ID, Name: name, Mark: newMark(), State: waiting, Basis: basis, Until: web.Time{Time: now().Add(proofLasts)}, Created: web.Time{Time: now()}}
	if basis == byProof {
		z.Proof = newProof()
	}
	return z
}

func createZone(d desk) error {
	var in struct{ Name string }
	if err := read(d.Call, &in); err != nil {
		return err
	}
	p, err := d.permit()
	if err != nil {
		return err
	}
	name, err := ascii(in.Name)
	if err != nil || len(name)+len(challenge) > longest {
		return bad("That is not the name of a domain, such as example.org")
	}
	parent, basis := p.parentOf(name), byProof
	if parent != "" {
		label, _, _ := strings.Cut(name, ".")
		if err := checkLabel(label); err != nil {
			return err
		}
		basis = byParent
	}
	z := d.newZone(p, name, basis)
	if parent != "" {
		if _, err := d.make(&z, true); err != nil {
			return err
		}
		d.note("create", z, nil)
		return d.answer(http.StatusCreated, z.ID)
	}
	if err := d.Tx(func(tx pgx.Tx) error {
		if err := alone(d.Context(), tx); err != nil {
			return err
		}
		if err := d.keep(tx); err != nil {
			return err
		}
		earlier, err := d.attempt(tx, z)
		if err != nil {
			return err
		}
		if earlier != nil {
			z = *earlier
			return nil
		}
		if err := d.free(tx, p, z, nil); err != nil {
			return err
		}
		if err := d.mayWait(tx); err != nil {
			return err
		}
		return z.store(d, tx)
	}); err != nil {
		return err
	}
	d.note("create", z, nil)
	return d.answer(http.StatusCreated, z.ID)
}

// reason is why the provider gave a zone away. It can speak of others, so only the
// provider reads it.
const reason = "reason"

// note writes a row of the audit log about a zone, in the place of the one that
// only has its id. Its tenant reads it too when the provider did it.
func (d desk) note(action string, z zone, more map[string]any) {
	if err := d.Audit.RecordFor(d.Context(), d.DB, d.place.Tenant, z.entry(action, d.place.Tenant, more), reason); err != nil {
		d.Log.Error("cannot write the audit row of a DNS zone", "name", z.Name, "action", action, "error", err)
	}
}

// tenant is whose zone it is. The vDC cannot be deleted while it has one.
func (z zone) tenant(ctx context.Context, db authz.Querier) (tenant string, err error) {
	if err := db.QueryRow(ctx, `SELECT tenant_id FROM vdcs WHERE id = $1`, z.VDC).Scan(&tenant); err != nil {
		return "", fmt.Errorf("look up the tenant of a DNS zone: %w", err)
	}
	return tenant, nil
}

func (z zone) entry(action, tenant string, more map[string]any) audit.Entry {
	details := map[string]any{"vdcId": z.VDC, "tenantId": tenant, "basis": z.Basis}
	maps.Copy(details, more)
	return audit.Entry{Action: action, Category: "dns", ResourceType: "dns_zone", ResourceID: z.ID, ResourceName: z.Name, Details: details}
}

// keep makes whoever deletes the vDC wait for the transaction, and find what it
// stores. It comes before any row of ours is touched, because the deletion locks
// the vDC first too.
func (d desk) keep(tx pgx.Tx) error {
	tag, err := tx.Exec(d.Context(), `SELECT FROM vdcs WHERE id = $1 FOR KEY SHARE`, d.place.ID)
	if err == nil && tag.RowsAffected() == 0 {
		err = missing("virtual datacenter")
	}
	return err
}

// attempt returns the row of an earlier attempt of the vDC at the same name. One
// that ran out is deleted.
func (d desk) attempt(tx pgx.Tx, z zone) (*zone, error) {
	if _, err := tx.Exec(d.Context(), `DELETE FROM dns_zones WHERE vdc_id = $1 AND state = 'waiting' AND until < $2`, z.VDC, now()); err != nil {
		return nil, err
	}
	found, err := zones(d.Context(), tx, `vdc_id = $1 AND name = $2 AND state = 'waiting'`, z.VDC, z.Name)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

// mayWait refuses another row while too many wait: for their proof, or because
// making the zone failed.
func (d desk) mayWait(tx pgx.Tx) error {
	var n int
	if err := tx.QueryRow(d.Context(), `SELECT count(*) FROM dns_zones WHERE vdc_id = $1 AND state = 'waiting'`, d.place.ID).Scan(&n); err != nil {
		return err
	}
	if n >= mostWaiting {
		return coded(http.StatusConflict, "DNS_TOO_MANY", fmt.Sprintf("%d names wait already. Finish or delete one of them first.", n))
	}
	return nil
}

func (z zone) store(d desk, tx pgx.Tx) error {
	_, err := tx.Exec(d.Context(), `INSERT INTO dns_zones (id, server_id, vdc_id, name, mark, state, basis, proof, until, sent_at, made_by, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, nullif($11, ''), $12)`,
		z.ID, z.Server, z.VDC, z.Name, z.Mark, z.State, z.Basis, z.Proof, z.Until.Time, z.sent(), d.Caller.UserID, z.Created.Time)
	return err
}

// sent is when the last request went out, or nil.
func (z zone) sent() *time.Time {
	if z.SentAt == nil {
		return nil
	}
	return &z.SentAt.Time
}

func (d desk) taken(z zone, why string) error {
	d.Log.Info("a tenant cannot have a DNS zone", "name", z.Name, "vdc", z.VDC, "tenant", d.place.Tenant, "why", why)
	if d.tells {
		return coded(http.StatusConflict, nameTaken, "This virtual datacenter cannot have "+z.Name+": "+why)
	}
	return errTaken
}

// free checks in a transaction that a zone may have its name and that there is
// room for it. onServer is what the DNS server has, or nil before it was asked.
func (d desk) free(tx pgx.Tx, p *permit, z zone, onServer []remote) error {
	b, err := readBook(d.Context(), d.Kit, tx)
	if err != nil {
		return err
	}
	b.zones = onServer
	if why := b.refuse(d.claim(p, z)); why != "" {
		return d.taken(z, why)
	}
	// The name itself counts once, also when it is held for this vDC.
	var n int
	if err := tx.QueryRow(d.Context(), `SELECT (SELECT count(*) FROM dns_zones z WHERE z.vdc_id = $1 AND z.state <> 'waiting' AND z.name <> $2)
		+ (SELECT count(*) FROM dns_freed f WHERE f.vdc_id = $1 AND f.until > $3 AND f.name <> $2 AND NOT EXISTS (SELECT FROM dns_zones z WHERE z.name = f.name AND z.state <> 'waiting'))`, z.VDC, z.Name, now()).Scan(&n); err != nil {
		return err
	}
	if n >= p.most {
		return coded(http.StatusConflict, "DNS_LIMIT", fmt.Sprintf("This virtual datacenter can have %d zones. Names that are still held for it count too.", p.most))
	}
	return nil
}

func (d desk) claim(p *permit, z zone) claim {
	return claim{name: z.Name, parent: p.parentOf(z.Name), tenant: d.place.Tenant, row: z.ID, mark: z.Mark, vouched: z.Basis == byProvider}
}

// make puts a zone on the DNS server. Its row waits, or is new and not stored yet.
// existed says that the zone was there already and only got the mark of the row.
func (d desk) make(z *zone, fresh bool) (existed bool, err error) {
	p, err := d.permit()
	if err != nil {
		return false, err
	}
	if p.Paused {
		return false, errPaused
	}
	c, err := p.client(d.Kit)
	if err != nil {
		return false, err
	}
	there, adopt, err := d.onServer(c, p, *z)
	if err != nil {
		return false, err
	}
	if err := d.Tx(func(tx pgx.Tx) error {
		if err := alone(d.Context(), tx); err != nil {
			return err
		}
		if err := d.keep(tx); err != nil {
			return err
		}
		// What the provider allows may have changed since.
		p, err := permitOf(d.Context(), d.Kit, tx, z.VDC)
		switch {
		case err != nil:
			return err
		case p == nil || p.server.ID != z.Server || z.Basis == byParent && p.parentOf(z.Name) == "":
			return d.taken(*z, "the provider does not allow it any more")
		case p.Paused:
			return errPaused
		}
		earlier, err := d.attempt(tx, *z)
		if err != nil {
			return err
		}
		if earlier == nil && !fresh {
			return missing("DNS zone")
		}
		if earlier != nil {
			earlier.Basis = z.Basis
			*z = *earlier
		}
		if err := d.free(tx, p, *z, there); err != nil {
			return err
		}
		z.State, z.SentAt = making, &web.Time{Time: now()}
		if earlier == nil {
			// It waits again when it cannot be made. The provider is not held up by what
			// a tenant left.
			if !d.tells {
				if err := d.mayWait(tx); err != nil {
					return err
				}
			}
			return z.store(d, tx)
		}
		tag, err := tx.Exec(d.Context(), `UPDATE dns_zones SET state = $2, sent_at = $3, basis = $4, problem = '' WHERE id = $1`, z.ID, z.State, z.sent(), z.Basis)
		if err == nil && tag.RowsAffected() == 0 {
			err = missing("DNS zone")
		}
		return err
	}); err != nil {
		if database.Duplicate(err) {
			err = d.taken(*z, "somebody else was faster")
		}
		return false, err
	}
	once.Changed(d.Context())
	if adopt != nil {
		return true, d.made(c, *z, c.mark(d.Context(), *adopt, z.Mark))
	}
	return false, d.made(c, *z, c.create(d.Context(), p.server, *z))
}

// onServer asks for the zones of the DNS server. A name below a parent domain is
// also taken when the provider has a record there. adopt is the zone when it is on
// the server already, and the provider gives it to the vDC at this moment. It is
// not in the list then. A tenant who repeats an attempt of the provider never gets
// a zone that is there: the provider may have made it for itself since.
func (d desk) onServer(c *client, p *permit, z zone) (there []remote, adopt *remote, err error) {
	if there, err = c.zones(d.Context()); err != nil {
		return nil, nil, d.away(p.server, err)
	}
	if i := slices.IndexFunc(there, func(r remote) bool { return r.Name == z.Name && r.Account != z.Mark }); i >= 0 && z.Basis == byProvider && d.tells {
		rows, err := zones(d.Context(), d.DB, `state <> 'waiting'`)
		if err != nil {
			return nil, nil, err
		}
		if adopt, err = c.zone(d.Context(), z.Name); err != nil {
			return nil, nil, d.away(p.server, err)
		}
		if there = slices.Delete(there, i, i+1); adopt != nil {
			if why := adoptable(*adopt, rows); why != "" {
				return nil, nil, d.taken(z, why)
			}
			return there, adopt, nil
		}
	}
	for _, name := range (book{zones: there}).above(d.claim(p, z)) {
		above, err := c.zone(d.Context(), name)
		if err != nil {
			return nil, nil, d.away(p.server, err)
		}
		if above != nil && above.occupied(z.Name) {
			return nil, nil, d.taken(z, "there is a record at or below it in "+name)
		}
	}
	return there, nil, nil
}

// away is the answer when nothing was changed because the DNS server cannot be
// asked. A tenant does not learn what is wrong with it.
func (d desk) away(s server, err error) error { return away(d.Kit, s, err) }

func away(k *api.Kit, s server, err error) error {
	k.Log.Warn("a DNS server cannot be used", "server", s.Name, "error", err)
	return errAway
}

// create asks PowerDNS for a zone with the name servers and the SOA of the
// provider. Without an SOA it would take one that names no real server.
func (c *client) create(ctx context.Context, s server, z zone) error {
	hosts := make([]string, len(s.NameServers))
	for i, host := range s.NameServers {
		hosts[i] = host + "."
	}
	user, host, _ := strings.Cut(s.SOA.Contact, "@")
	contact := strings.ReplaceAll(user, ".", `\.`) + "." + host + "."
	content := fmt.Sprintf("%s %s 0 %d %d %d %d", hosts[0], contact, s.SOA.Refresh, s.SOA.Retry, s.SOA.Expire, s.SOA.Minimum)
	return c.send(ctx, http.MethodPost, "/zones", map[string]any{
		"name": z.Name + ".", "kind": s.Kind, "account": z.Mark, "nameservers": hosts, "soa_edit_api": usualSOAEdit,
		"rrsets": []rrset{{Name: z.Name + ".", Type: "SOA", TTL: usualRecordTTL, Records: []record{{Content: content}}}},
	}, nil)
}

const usualRecordTTL = 3600

// made writes down what became of a zone that was asked for. After an error it
// looks whether the zone is there with our mark. So a second request for the same
// row is safe.
func (d desk) made(c *client, z zone, failed error) error {
	if failed == nil {
		return d.become(z, making, active, "")
	}
	d.Log.Warn("a DNS zone may not be there", "name", z.Name, "error", failed)
	there, err := c.zone(d.Context(), z.Name)
	conflict := answered(failed) == http.StatusConflict
	switch {
	case there != nil && there.Account == z.Mark:
		return d.become(z, making, active, "")
	case maybeDone(failed) || conflict && err != nil:
		return errUnsure // the job looks again
	case conflict || there != nil && z.Basis != byProvider:
		if err := d.become(z, making, waiting, nameTaken); err != nil {
			return err
		}
		return errTaken
	}
	if err := d.become(z, making, waiting, notMade); err != nil {
		return err
	}
	return coded(http.StatusBadGateway, notMade, problems[notMade])
}

// become moves a zone to another state, unless something else happened to it.
func (d desk) become(z zone, from, to, problem string) error {
	return become(d.Context(), d.DB, z, from, to, problem)
}

func become(ctx context.Context, db interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}, z zone, from, to, problem string) error {
	tag, err := db.Exec(ctx, `UPDATE dns_zones SET state = $4, problem = $5 WHERE id = $1 AND state = $2 AND sent_at = $3`, z.ID, from, z.sent(), to, problem)
	if err == nil && tag.RowsAffected() == 0 {
		err = errBusy
	}
	return err
}

// turn lets one look at a domain through every ten seconds.
func (d desk) turn(z zone) error {
	at := now()
	tag, err := d.DB.Exec(d.Context(), `UPDATE dns_zones SET looked_at = $2 WHERE id = $1 AND (looked_at IS NULL OR looked_at <= $3)`, z.ID, at, at.Add(-betweenAsks))
	if err == nil && tag.RowsAffected() == 0 {
		d.W.Header().Set("Retry-After", strconv.Itoa(int(betweenAsks.Seconds())))
		err = coded(http.StatusTooManyRequests, "DNS_TOO_SOON", "Somebody has just looked. Wait ten seconds.")
	}
	return err
}

// looking waits for the other looks of a vDC. Otherwise a tenant could have this
// server ask others for many domains at once.
func (d desk) looking() (end func()) { return workshopOf(d.Kit).turn("looks of " + d.place.ID) }

// ourNameServers are those of all DNS servers of the provider.
func (d desk) ourNameServers() (out []string, err error) {
	all, err := servers(d.Context(), d.DB, ``)
	for _, s := range all {
		out = append(out, s.NameServers...)
	}
	return out, err
}

func proveZone(d desk, z zone) error {
	switch {
	case z.State == active:
		return d.answer(http.StatusOK, z.ID)
	case z.State != waiting:
		return errBusy
	case z.Until.Before(now()):
		return coded(http.StatusConflict, "DNS_PROOF_OVER", "This attempt ran out. Ask for the domain again.")
	}
	p, err := d.permit()
	if err != nil {
		return err
	}
	if p.Paused {
		return errPaused
	}
	if err := d.turn(z); err != nil {
		return err
	}
	if z.Basis == byProof {
		v, err := d.proof(z)
		if err != nil {
			return err
		}
		if v.here {
			return coded(http.StatusConflict, "DNS_POINTS_HERE", v.text+" Ask the provider to give you the zone.")
		}
		if !v.ok {
			return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": v.text, "code": "DNS_NOT_PROVEN", "asked": append([]asked{}, v.asked...)}}
		}
	}
	if _, err := d.make(&z, false); err != nil {
		return err
	}
	d.note("prove", z, nil)
	return d.answer(http.StatusOK, z.ID)
}

func (d desk) proof(z zone) (verdict, error) {
	ours, err := d.ourNameServers()
	if err != nil {
		return verdict{}, err
	}
	defer d.looking()()
	return NamesOf(d.Kit).prove(d.Context(), z.Name, z.Proof, ours), nil
}

func lookZone(d desk, z zone) error {
	if err := d.turn(z); err != nil {
		return err
	}
	defer d.looking()()
	s, err := serverByID(d.Context(), d.DB, z.Server)
	if err != nil {
		return err
	}
	here, found, err := NamesOf(d.Kit).look(d.Context(), z.Name, s.NameServers)
	if err != nil {
		return coded(http.StatusConflict, "DNS_NOT_FOUND", err.Error())
	}
	return d.JSON(http.StatusOK, map[string]any{"pointsHere": here, "found": found})
}
