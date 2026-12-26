package tenantdns

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

const (
	mostRecords = 50
	mostSets    = 2000
	mostContent = 1 << 20 // of a whole zone
)

// set is all records of one name and type, as a person reads them.
type set struct {
	Zone    string   `json:"zone,omitempty"` // of one that is shown alone
	Name    string   `json:"name"`           // without the domain, @ for the domain itself
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	Records []string `json:"records"`
	Off     []string `json:"off"` // switched off on the DNS server
	// Writable is false for what belongs to the provider, and Why says so.
	Writable bool   `json:"writable"`
	Why      string `json:"why"`
	// Warning is about an address that somebody else can have.
	Warning string `json:"warning"`
	// Follows is what the set follows, or nil.
	Follows *followed `json:"follows"`
	// Seen stands for the set as it is. A change has to send it back.
	Seen string `json:"seen"`
}

const (
	ofProvider   = "The provider looks after this record."
	unknownKind  = "Records of this type cannot be changed here."
	unknownWords = "This was written by other means and cannot be changed here."
)

// show turns a set of PowerDNS into one for a person.
func show(r rrset, zone string) set {
	name := canon(r.Name)
	out := set{Name: relative(name, zone), Type: r.Type, TTL: r.TTL, Records: []string{}, Off: []string{}, Writable: true, Seen: r.seen()}
	k, known := kinds[r.Type]
	switch again, err := whole(out.Name, zone, r.Type); {
	case r.Type == "SOA" || r.Type == "NS" && name == zone:
		out.Writable, out.Why = false, ofProvider
	case !known:
		out.Writable, out.Why = false, unknownKind
	case err != nil || again != name:
		out.Writable, out.Why = false, unknownWords
	}
	for _, c := range r.Records {
		text := c.Content
		if known {
			var ok bool
			if text, ok = k.shown(text); !ok {
				out.Writable, out.Why = false, unknownWords
			}
		}
		if c.Disabled {
			out.Off = append(out.Off, text)
		} else {
			out.Records = append(out.Records, text)
		}
	}
	slices.Sort(out.Records)
	slices.Sort(out.Off)
	return out
}

// showAll is show for sets of a zone, with what they follow and what to know of their
// addresses.
func (d desk) showAll(z zone, sets []rrset) ([]set, error) {
	linked, err := links(d.Context(), d.DB, `zone_id = $1`, z.ID)
	if err != nil {
		return nil, err
	}
	out, addresses := []set{}, []string{}
	for _, r := range sets {
		s := show(r, z.Name)
		if s.isAddress() {
			addresses = append(addresses, s.Records...)
		}
		if i := slices.IndexFunc(linked, func(l link) bool { return l.Name == canon(r.Name) && l.Type == r.Type }); i >= 0 {
			if s.Follows, err = linked[i].shown(d.Context(), d.Kit, r); err != nil {
				return nil, err
			}
			s.Writable, s.Why = false, followsWords
		}
		out = append(out, s)
	}
	strange, err := held.Strange(d.Context(), d.DB, z.VDC, addresses)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].isAddress() {
			out[i].warn(strange)
		}
	}
	return out, nil
}

func (s set) isAddress() bool { return s.Type == "A" || s.Type == "AAAA" }

// warn says which addresses of a set the vDC does not have.
func (s *set) warn(strange []string) {
	if not := slices.DeleteFunc(slices.Clone(s.Records), func(a string) bool { return !slices.Contains(strange, a) }); len(not) > 0 {
		s.Warning = "This virtual datacenter does not have " + strings.Join(not, ", ") + ". Whoever has or gets that public address answers for this name."
	}
}

// single is showAll for a set without the others of its zone, so it says where it is.
func (d desk) single(z zone, r rrset) (set, error) {
	all, err := d.showAll(z, []rrset{r})
	if err != nil {
		return set{}, err
	}
	all[0].Zone = z.Name
	return all[0], nil
}

// answerSet shows a set as it is now.
func (d desk) answerSet(z zone, r rrset) error {
	s, err := d.single(z, r)
	if err != nil {
		return err
	}
	return d.JSON(http.StatusOK, s)
}

// seen returns a digest of a set. PowerDNS keeps no order, so the order does not
// count.
func (r rrset) seen() string {
	lines := []string{}
	for _, c := range r.Records {
		lines = append(lines, fmt.Sprintf("%v %s", c.Disabled, c.Content))
	}
	slices.Sort(lines)
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\n%s\n", canon(r.Name), r.Type)
	if len(lines) > 0 {
		_, _ = fmt.Fprintf(h, "%d\n%s", r.TTL, strings.Join(lines, "\n"))
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// set returns the records of a name and type, or an empty set.
func (z remote) set(name, of string) rrset {
	for _, r := range z.Sets {
		if canon(r.Name) == name && r.Type == of {
			return r
		}
	}
	return rrset{Name: name + ".", Type: of}
}

// isOn reports whether a set has a record that is not switched off.
func (r rrset) isOn() bool {
	return slices.ContainsFunc(r.Records, func(c record) bool { return !c.Disabled })
}

// workshop is what all requests of a server share: whose turn it is on a zone, and
// which names a request without an answer may still change.
type workshop struct {
	mu     sync.Mutex
	turns  map[string]*sync.Mutex
	unsure map[string]time.Time
}

func workshopOf(k *api.Kit) *workshop {
	return api.Shared(k, func() *workshop { return &workshop{turns: map[string]*sync.Mutex{}, unsure: map[string]time.Time{}} })
}

// turn waits until nobody else changes a zone. PowerDNS has no write on a
// condition, so two changes of one set must not overlap here.
func (w *workshop) turn(zone string) (end func()) {
	w.mu.Lock()
	if w.turns[zone] == nil {
		w.turns[zone] = &sync.Mutex{}
	}
	m := w.turns[zone]
	w.mu.Unlock()
	m.Lock()
	return m.Unlock
}

func (w *workshop) isUnsure(name string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for name, until := range w.unsure {
		if time.Now().After(until) {
			delete(w.unsure, name)
		}
	}
	_, is := w.unsure[name]
	return is
}

func (w *workshop) setUnsure(name string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.unsure[name] = time.Now().Add(mayArrive)
}

// open reads the zone of a row from PowerDNS, when it still is that zone.
func (d desk) open(z zone) (*client, *remote, server, error) {
	s, err := serverByID(d.Context(), d.DB, z.Server)
	if err != nil {
		return nil, nil, s, err
	}
	switch z.State {
	case active:
	case waiting:
		return nil, nil, s, coded(http.StatusConflict, "DNS_NOT_THERE", "This zone is not on the DNS server yet.")
	default:
		return nil, nil, s, errBusy
	}
	c, err := s.client(d.Kit)
	if err != nil {
		return nil, nil, s, err
	}
	there, err := c.zone(d.Context(), z.Name)
	if err != nil {
		return nil, nil, s, d.away(s, err)
	}
	problem := z.compare(there)
	if err := setProblem(d.Context(), d.Kit, z, problem); err != nil {
		return nil, nil, s, err
	}
	if problem != "" {
		return nil, nil, s, coded(http.StatusConflict, problem, problems[problem])
	}
	return c, there, s, nil
}

// compare returns what is wrong with the zone of a row on the server, or "".
func (z zone) compare(there *remote) string {
	switch {
	case there == nil:
		return zoneMissing
	case there.Account != z.Mark:
		return zoneForeign
	}
	return ""
}

// setProblem writes down what was found about a zone that is active.
func setProblem(ctx context.Context, k *api.Kit, z zone, problem string) error {
	if z.Problem == problem {
		return nil
	}
	_, err := k.DB.Exec(ctx, `UPDATE dns_zones SET problem = $2 WHERE id = $1 AND state = 'active'`, z.ID, problem)
	return err
}

func listRecords(d desk, z zone) error {
	_, there, s, err := d.open(z)
	if err != nil {
		return err
	}
	z.Problem = ""
	// A comment can be all that is left of one.
	sets, err := d.showAll(z, slices.DeleteFunc(there.Sets, func(r rrset) bool { return len(r.Records) == 0 }))
	if err != nil {
		return err
	}
	slices.SortFunc(sets, func(a, b set) int {
		top := func(s set) int { return cmp.Compare(strings.Count(s.Name, "@"), 0) }
		return cmp.Or(top(b)-top(a), strings.Compare(a.Name, b.Name), strings.Compare(a.Type, b.Type))
	})
	return d.JSON(http.StatusOK, map[string]any{"zone": shownZone(z, s), "sets": sets})
}

func fileOf(d desk, z zone) error {
	c, _, s, err := d.open(z)
	if err != nil {
		return err
	}
	var text string
	if err := c.send(d.Context(), http.MethodGet, c.at(z.Name)+"/export", nil, &text); err != nil {
		return d.away(s, err)
	}
	h := d.W.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", `attachment; filename="`+z.Name+`.zone"`)
	_, _ = io.WriteString(d.W, text)
	return nil
}

var formType = regexp.MustCompile(`^[A-Z][A-Z0-9]{0,15}$`)

// setOf reads which set a request is about.
func (d desk) setOf(z zone) (name, of string, err error) {
	of = strings.ToUpper(d.Param("type"))
	if !formType.MatchString(of) {
		return "", "", bad("%q is no type of a record", d.Param("type"))
	}
	name, err = whole(d.Param("name"), z.Name, of)
	return name, of, err
}

func showSet(d desk, z zone) error {
	name, of, err := d.setOf(z)
	if err != nil {
		return err
	}
	_, there, _, err := d.open(z)
	if err != nil {
		return err
	}
	return d.answerSet(z, there.set(name, of))
}

// lookFirst refuses a change by somebody who has not seen the set as it is.
func lookFirst(now set) error {
	return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{
		"error": "These records are not as you have seen them. Look at them again before you change them.", "code": "LOOK_FIRST", "set": now}}
}

var errFollows = coded(http.StatusConflict, "DNS_FOLLOWS", followsWords)

// edit is a change of one set, after everything about the zone was checked.
type edit struct {
	desk
	pen
	zone   zone
	there  *remote
	before rrset
	link   *link // what the set follows, or nil
}

// begin waits for the turn of a change, reads the zone and compares the set with
// what the caller has seen. Only a change of what a set follows may touch one that
// follows something. Call end when the change is over.
func (d desk) begin(z zone, seen string, follows bool) (e *edit, end func(), err error) {
	name, of, err := d.setOf(z)
	if err != nil {
		return nil, nil, err
	}
	w := workshopOf(d.Kit)
	over := w.turn(z.ID)
	defer func() {
		if err != nil {
			over()
		}
	}()
	if w.isUnsure(z.ID + " " + name) {
		return nil, nil, errBusy
	}
	// The zone may have changed while others had their turn.
	now, err := zones(d.Context(), d.DB, `id = $1`, z.ID)
	if err != nil {
		return nil, nil, err
	}
	if len(now) == 0 {
		return nil, nil, missing("DNS zone")
	}
	c, there, s, err := d.open(now[0])
	if err != nil {
		return nil, nil, err
	}
	if s.Paused {
		return nil, nil, errPaused
	}
	before := there.set(name, of)
	if plain := show(before, z.Name); !plain.Writable {
		return nil, nil, coded(http.StatusBadRequest, "DNS_NOT_WRITABLE", plain.Why)
	}
	if seen != before.seen() {
		shown, err := d.single(now[0], before)
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, lookFirst(shown)
	}
	linked, err := links(d.Context(), d.DB, `zone_id = $1 AND name = $2 AND type = $3`, z.ID, name, of)
	if err != nil {
		return nil, nil, err
	}
	e = &edit{desk: d, pen: pen{d.Kit, s, c, z.Name, z.ID + " " + name}, zone: now[0], there: there, before: before}
	if len(linked) > 0 {
		if !follows {
			return nil, nil, errFollows
		}
		e.link = &linked[0]
	}
	return e, over, nil
}

func setRecords(d desk, z zone) error {
	var in struct {
		TTL     int
		Records []string
		Follow  json.RawMessage
		Seen    string
	}
	if err := read(d.Call, &in); err != nil {
		return err
	}
	if in.Follow != nil && string(in.Follow) == "null" && in.Records == nil {
		return d.letGo(z, in.Seen)
	}
	if in.Follow != nil && string(in.Follow) != "null" {
		var to struct{ Kind, ID string }
		if json.Unmarshal(in.Follow, &to) != nil || to.Kind == "" || to.ID == "" {
			return bad("Say with a kind and an id what these records shall follow")
		}
		if in.Records != nil {
			return bad("Give either the records, or what they shall follow")
		}
		return d.follow(z, in.Seen, in.TTL, to.Kind, to.ID)
	}
	e, end, err := d.begin(z, in.Seen, false)
	if err != nil {
		return err
	}
	defer end()
	want, err := e.wanted(in.TTL, in.Records)
	if err != nil {
		return err
	}
	return e.write(want)
}

func removeRecords(d desk, z zone) error {
	e, end, err := d.begin(z, d.R.URL.Query().Get("seen"), false)
	if err != nil {
		return err
	}
	defer end()
	return e.write(rrset{Name: e.before.Name, Type: e.before.Type})
}

// wanted checks what somebody typed and returns the whole set as it shall be.
func (e *edit) wanted(ttl int, typed []string) (rrset, error) {
	out := rrset{Name: e.before.Name, Type: e.before.Type, TTL: ttl}
	if out.TTL == 0 {
		out.TTL = cmp.Or(e.before.TTL, min(max(usualRecordTTL, e.server.TTL.Least), e.server.TTL.Most))
	}
	if out.TTL < e.server.TTL.Least || out.TTL > e.server.TTL.Most {
		return out, bad("The TTL is between %d and %d seconds", e.server.TTL.Least, e.server.TTL.Most)
	}
	switch n := len(typed); {
	case n == 0:
		return out, bad("Give at least one record, or delete the set")
	case n > mostRecords:
		return out, bad("There can be %d records of one name and type at most", mostRecords)
	case n > 1 && out.Type == "CNAME":
		return out, bad("A name has one alias at most")
	}
	for _, text := range typed {
		content, err := kinds[out.Type].stored(text)
		if err != nil {
			return out, err
		}
		if slices.ContainsFunc(out.Records, func(c record) bool { return c.Content == content }) {
			return out, bad("%q is there twice", text)
		}
		out.Records = append(out.Records, record{Content: content})
	}
	// What the provider switched off stays, unless it is switched on this way.
	for _, c := range e.before.Records {
		if c.Disabled && !slices.ContainsFunc(out.Records, func(o record) bool { return o.Content == c.Content }) {
			if out.Type == "CNAME" {
				return out, bad("A name has one alias at most, and the one to %s is switched off. Delete these records first, or send that alias to switch it on", strings.TrimSuffix(c.Content, "."))
			}
			out.Records = append(out.Records, c)
		}
	}
	return out, e.there.fits(out)
}

// serves reports whether a set names a host as a name server.
func (r rrset) serves(host string) bool {
	return r.Type == "NS" && slices.ContainsFunc(r.Records, func(c record) bool { return canon(c.Content) == host })
}

// fits refuses a set that the others in the zone rule out.
func (z remote) fits(want rrset) error {
	name := canon(want.Name)
	if name == z.Name && want.Type == "CNAME" {
		return bad("The domain itself cannot be an alias")
	}
	// Below a name that is given to other name servers, only their addresses count.
	hidden := func(cut, below rrset) bool {
		at, host := canon(cut.Name), canon(below.Name)
		return cut.Type == "NS" && at != z.Name && host != at && within(host, at) && !((below.Type == "A" || below.Type == "AAAA") && cut.serves(host))
	}
	sets, size := 1, 0
	for _, c := range want.Records {
		size += len(want.Name) + len(c.Content)
	}
	for _, s := range z.Sets {
		at := canon(s.Name)
		if at == name && s.Type == want.Type || len(s.Records) == 0 {
			continue
		}
		sets++
		for _, c := range s.Records {
			size += len(s.Name) + len(c.Content)
		}
		if !s.isOn() {
			continue
		}
		switch {
		case at == name && (want.Type == "CNAME" || s.Type == "CNAME"):
			return bad("An alias is the only record at its name, and there is a set of the type %s", s.Type)
		case at == name && name != z.Name && s.Type != "DS" && (want.Type == "NS" || s.Type == "NS"):
			return bad("A name that is given to other name servers has no other records here, and there is a set of the type %s", s.Type)
		case hidden(want, s):
			return bad("The records of %s would vanish, because it is below this name", at)
		case hidden(s, want):
			return bad("Nobody would see this record, because %s is given to other name servers", at)
		}
	}
	if sets > mostSets {
		return bad("A zone has %d sets of records at most", mostSets)
	}
	if size > mostContent {
		return bad("The records of a zone have 1 MB at most")
	}
	return nil
}

// write puts a set in the place of the one before, and answers with it. Without records
// it deletes it.
func (e *edit) write(want rrset) error {
	now, err := e.put(e.Context(), e.before, want)
	if err != nil {
		return err
	}
	if want.seen() != e.before.seen() {
		e.record(now, nil)
	}
	return e.answerSet(e.zone, now)
}

// record writes the set before and after into the audit log.
func (e *edit) record(after rrset, more map[string]any) {
	if err := e.Audit.RecordFor(e.Context(), e.DB, e.desk.place.Tenant, e.zone.setEntry(e.before, after, more)); err != nil {
		e.Log.Error("cannot write the audit row of a DNS record", "zone", e.zone.Name, "error", err)
	}
}

func (z zone) setEntry(before, after rrset, more map[string]any) audit.Entry {
	action := "update"
	if len(after.Records) == 0 {
		action = "delete"
	}
	details := map[string]any{"zone": z.Name, "vdcId": z.VDC, "before": brief(before), "after": brief(after)}
	maps.Copy(details, more)
	return audit.Entry{Action: action, Category: "dns", ResourceType: "dns_record", ResourceID: z.ID, ResourceName: canon(after.Name) + " " + after.Type, Details: details}
}

// brief is a set for the audit log, which need not hold a whole page of text.
func brief(r rrset) map[string]any {
	const most = 8192
	records, size := []record{}, 0
	for _, c := range r.Records {
		if size += len(c.Content); size > most {
			return map[string]any{"ttl": r.TTL, "records": records, "more": len(r.Records) - len(records)}
		}
		records = append(records, c)
	}
	return map[string]any{"ttl": r.TTL, "records": records}
}
