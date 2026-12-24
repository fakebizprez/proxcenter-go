package pbs

import (
	"cmp"
	"context"
	"errors"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/text/collate"
	"golang.org/x/text/language"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// backup is one backup on a server.
type backup struct {
	raw             row
	store, ns, kind string
	id, name        string // of the machine
	at, size        float64
	verified        bool
}

// contents is everything a server holds, newest first.
type contents struct {
	backups  []backup
	warnings []warning
	read     time.Time
}

// warning is what went wrong with one datastore.
type warning struct{ store, text string }

// show words it for the caller. The reason can name a namespace of somebody
// else, so a tenant that only has a part of the server does not get it.
func (w warning) show(whole bool) string {
	text := "Failed to fetch datastore '" + w.store + "'"
	if whole {
		text += ": " + w.text
	}
	return text
}

// all reads every backup of the server. It takes long on a large one, so use
// cache.of.
func (s server) all() (contents, error) {
	v, err := s.get("/admin/datastore")
	if err != nil {
		return contents{}, err
	}
	if _, ok := v.([]any); !ok { // or a server that talks nonsense would seem empty
		return contents{}, errors.New("the backup server sent no list of datastores")
	}
	out := contents{read: time.Now()}
	for _, found := range each(objects(v), func(r row) contents {
		name := storeName(r)
		if name == "" {
			return contents{}
		}
		found, err := s.inStore(name)
		if err != nil {
			s.Log.Warn("cannot read the backups of a datastore", "connection", s.conn.ID, "datastore", name, "error", err)
			return contents{warnings: []warning{{name, err.Error()}}}
		}
		return contents{backups: found}
	}) {
		out.backups = append(out.backups, found.backups...)
		out.warnings = append(out.warnings, found.warnings...)
	}
	slices.SortStableFunc(out.backups, func(a, b backup) int { return cmp.Compare(b.at, a.at) })
	return out, nil
}

// inStore reads the backups of a datastore. One namespace that fails hides them
// all, as in Node.
func (s server) inStore(store string) ([]backup, error) {
	type found struct {
		backups []backup
		err     error
	}
	var out []backup
	for _, f := range each(s.namespaces(store), func(ns string) found {
		var f found
		var rows []row
		var notes map[string]string
		each([]func(){func() { rows, f.err = s.snapshots(store, ns) }, func() { notes = s.groupNotes(store, ns) }}, func(read func()) struct{} { read(); return struct{}{} })
		for _, r := range rows {
			f.backups = append(f.backups, readBackup(store, ns, r, notes))
		}
		return f
	}) {
		if f.err != nil {
			return nil, f.err
		}
		out = append(out, f.backups...)
	}
	return out, nil
}

func note(r row) string { text, _ := r["comment"].(string); return strings.TrimSpace(text) }

func machine(r row) string { return loose.Text(r["backup-type"]) + "/" + loose.Text(r["backup-id"]) }

// groupNotes reads the notes of the machines in a namespace. They name the
// backups without a note of their own, so a failure only costs those names.
func (s server) groupNotes(store, ns string) map[string]string {
	rows, _ := s.rows(datastore(store)+"/groups"+inNamespace(ns), false)
	out := map[string]string{}
	for _, r := range rows {
		if text := note(r); text != "" {
			out[machine(r)] = text
		}
	}
	return out
}

func readBackup(store, ns string, r row, notes map[string]string) backup {
	check, _ := r["verification"].(row)
	return backup{raw: r, store: store, ns: ns, kind: loose.Text(r["backup-type"]), id: loose.Text(r["backup-id"]), name: cmp.Or(note(r), notes[machine(r)]),
		at: number(r["backup-time"]), size: number(r["size"]), verified: check["state"] == "ok"}
}

// iso is the time in the name of a backup, which has no milliseconds.
func (b backup) iso() string {
	if b.at == 0 {
		return ""
	}
	return time.Unix(int64(b.at), 0).UTC().Format("2006-01-02T15:04:05Z")
}

// show makes the answer for one backup. slim leaves out the files and the
// record of the last check, which are most of it.
func (b backup) show(locale string, zone *time.Location, slim bool) row {
	when := func(seconds float64) string { return localTime(time.UnixMilli(int64(seconds*1000)).In(zone), locale) }
	place := b.store + "/"
	if b.ns != "" {
		place += b.ns + "/"
	}
	word := func(name string) string { // as a template string of JavaScript writes it
		if v, there := b.raw[name]; !there {
			return "undefined"
		} else if v == nil {
			return "null"
		}
		return loose.Text(b.raw[name])
	}
	check, _ := b.raw["verification"].(row)
	files := listOf(b.raw["files"])
	out := row{
		"id":        place + word("backup-type") + "/" + word("backup-id") + "/" + word("backup-time"),
		"datastore": b.store, "namespace": b.ns, "vmName": b.name, "backupTime": b.at, "backupTimeFormatted": "-", "backupTimeIso": b.iso(),
		"size": b.size, "sizeFormatted": formatBytes(b.size), "fileCount": len(files), "verified": b.verified, "verifiedAt": nil,
		"protected": or(b.raw["protected"], false), "owner": or(b.raw["owner"], ""), "comment": or(b.raw["comment"], ""),
	}
	copyFields(out, b.raw, "backupType", "backup-type", "backupId", "backup-id")
	if b.at != 0 {
		out["backupTimeFormatted"] = when(b.at)
	}
	if loose.Truthy(check["upid"]) {
		out["verifiedAt"] = when(number(check["last-run"]))
	}
	if !slim {
		out["files"], out["verification"] = files, or(b.raw["verification"], nil)
	}
	return out
}

// localTime writes a time as toLocaleString does in Node, for the languages
// ProxCenter has.
func localTime(t time.Time, locale string) string {
	half := func(morning, afternoon string) string {
		if t.Hour() < 12 {
			return morning
		}
		return afternoon
	}
	switch locale {
	case "fr":
		return t.Format("02/01/2006 15:04:05")
	case "de":
		return t.Format("2.1.2006, 15:04:05")
	case "es":
		return t.Format("2/1/2006, ") + strconv.Itoa(t.Hour()) + t.Format(":04:05")
	case "zh-CN":
		return t.Format("2006/1/2 15:04:05")
	case "zh-TW":
		return t.Format("2006/1/2\u2009") + half("上午", "下午") + t.Format("3:04:05")
	case "ko":
		return t.Format("2006. 1. 2. ") + half("오전", "오후") + t.Format(" 3:04:05")
	}
	return t.Format("1/2/2006, 3:04:05 PM")
}

// localeOf returns the language the user chose for the pages.
func localeOf(r *http.Request) string {
	locale := ""
	for _, c := range r.CookiesNamed("NEXT_LOCALE") {
		locale = c.Value
	}
	return locale
}

const (
	fresh = 5 * time.Minute  // what is younger is shown as it is
	stale = 30 * time.Minute // what is older is not shown
)

// cache keeps what each server holds, because reading it takes long and it
// changes a few times a day. It holds the backups of every tenant: the caller
// must filter them.
type cache struct {
	mu      sync.Mutex
	entries map[string]*entry
	changes int // counts the calls of forget
}

type entry struct {
	contents
	reading chan struct{} // closed when a read that runs now ends
	err     error         // of the last read
}

func newCache() *cache { return &cache{entries: map[string]*entry{}} }

// key names a server by its address too, so that a changed connection starts
// afresh.
func (s server) key() string { return s.conn.ID + " " + s.conn.BaseURL }

// of returns what a server holds, and whether it was kept from before.
func (c *cache) of(s server) (contents, bool, error) {
	c.mu.Lock()
	e := c.entries[s.key()]
	if e == nil {
		e = &entry{}
		c.entries[s.key()] = e
	}
	age := time.Since(e.contents.read)
	if age > fresh && e.reading == nil {
		c.start(s, e)
	}
	kept, reading := e.contents, e.reading
	c.mu.Unlock()
	if age <= stale {
		return kept, true, nil
	}
	select {
	case <-reading:
	case <-s.ctx.Done():
		return contents{}, false, s.ctx.Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return e.contents, false, e.err
}

// start reads a server for everyone who waits for it, so it goes on when the
// first of them leaves. The caller holds the lock.
func (c *cache) start(s server, e *entry) {
	done := make(chan struct{})
	e.reading = done
	s.ctx = context.WithoutCancel(s.ctx)
	go func() {
		found, err := s.all()
		c.mu.Lock()
		defer c.mu.Unlock()
		if e.reading, e.err = nil, err; err == nil {
			e.contents = found
		} else {
			s.Log.Warn("cannot read the backups of a server", "connection", s.conn.ID, "error", err)
		}
		close(done)
	}()
}

// read reads a server now and keeps the result.
func (c *cache) read(s server) (contents, error) {
	c.mu.Lock()
	before := c.changes
	c.mu.Unlock()
	found, err := s.all()
	if err != nil {
		return found, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.changes == before { // or it may still hold a backup that was deleted
		c.entries[s.key()] = &entry{contents: found}
	}
	return found, nil
}

// forget drops what was kept of a server. A read that runs now began before the
// change, so its result is not kept either.
func (c *cache) forget(s server) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.changes++
	delete(c.entries, s.key())
}

// jsNumber is a number of a query, which JavaScript takes for NaN when it is
// none. JSON has null for that.
type jsNumber float64

func (n jsNumber) MarshalJSON() ([]byte, error) {
	if f := float64(n); math.IsNaN(f) || math.IsInf(f, 0) {
		return []byte("null"), nil
	}
	return []byte(strconv.FormatFloat(float64(n), 'f', -1, 64)), nil
}

func pageNumber(q url.Values, name, usual string) float64 {
	n, ok := integer(cmp.Or(q.Get(name), usual))
	if !ok {
		return math.NaN()
	}
	return float64(n)
}

// cut returns the part of a list from start to end as slice does in JavaScript,
// where a negative place counts from the end.
func cut[T any](list []T, start, end float64) []T {
	at := func(n float64) int {
		if math.IsNaN(n) {
			return 0
		}
		if n < 0 {
			n += float64(len(list))
		}
		return int(max(0, min(n, float64(len(list)))))
	}
	from, to := at(start), at(end)
	if from >= to {
		return nil
	}
	return list[from:to]
}

// list answers GET backups.
func (a *area) list(c *api.Call) error {
	s, err := openPart(c, "backup.view")
	if err != nil {
		return err
	}
	places, whole, err := s.shown(c)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	var all contents
	kept := false
	if q.Get("noCache") == "1" {
		all, err = a.kept.read(s)
	} else {
		all, kept, err = a.kept.of(s)
	}
	if err != nil {
		return err
	}
	mine := all.backups
	if !whole {
		mine = nil
		for _, b := range all.backups {
			if slices.Contains(places, tenant.Namespace{Datastore: b.store, Namespace: b.ns}) {
				mine = append(mine, b)
			}
		}
	}
	names := []string{}
	for _, b := range mine {
		if !slices.Contains(names, b.ns) {
			names = append(names, b.ns)
		}
	}
	slices.SortFunc(names, func(a, b string) int { return loose.Compare(a, b) })
	bindings, err := bindingsOf(c, s)
	if err != nil {
		return err
	}

	search := strings.ToLower(q.Get("search"))
	matches := func(b backup) bool {
		has := func(text string) bool { return strings.Contains(strings.ToLower(text), search) }
		return (q.Get("datastore") == "" || b.store == q.Get("datastore")) && (!q.Has("namespace") || b.ns == q.Get("namespace")) && (q.Get("type") == "" || b.kind == q.Get("type")) &&
			(search == "" || has(b.id) || has(b.name) || has(b.store) || has(b.ns) || has(loose.Text(b.raw["comment"])))
	}
	var chosen []backup
	size, counts, verified, protected := 0.0, map[string]int{}, 0, 0
	for _, b := range mine {
		if !matches(b) {
			continue
		}
		chosen = append(chosen, b)
		size += b.size
		counts[b.kind]++
		if b.verified {
			verified++
		}
		if loose.Truthy(b.raw["protected"]) {
			protected++
		}
	}

	page, pageSize := pageNumber(q, "page", "1"), pageNumber(q, "pageSize", "50")
	first := (page - 1) * pageSize
	items := len(chosen)
	var part []backup
	if q.Get("groupBy") == "machine" {
		machines := byMachine(chosen)
		items = len(machines)
		part = slices.Concat(cut(machines, first, first+pageSize)...)
	} else {
		part = cut(chosen, first, first+pageSize)
	}
	pages := math.Ceil(float64(items) / pageSize)
	// Node also shows a tenant what is wrong with the datastores of others.
	warnings := []string{}
	for _, w := range all.warnings {
		if whole || stores(places).Has(w.store) {
			warnings = append(warnings, w.show(whole))
		}
	}
	shown := make([]row, len(part))
	for i, b := range part {
		shown[i] = b.show(localeOf(c.R), zone(c.Kit), q.Get("slim") == "1")
	}
	return c.JSON(http.StatusOK, data{row{
		"backups": shown, "namespaces": names, "bindings": bindings, "warnings": warnings, "fromCache": kept,
		"stats":      row{"total": len(chosen), "vmCount": counts["vm"], "ctCount": counts["ct"], "hostCount": counts["host"], "totalSize": size, "totalSizeFormatted": formatBytes(size), "verifiedCount": verified, "protectedCount": protected},
		"pagination": row{"page": jsNumber(page), "pageSize": jsNumber(pageSize), "totalPages": jsNumber(pages), "totalItems": items, "hasNext": page < pages, "hasPrev": page > 1},
	}})
}

// byMachine puts the backups of each machine together, newest first, and sorts
// the machines by name.
func byMachine(backups []backup) [][]backup {
	type key struct{ store, ns, kind, id string }
	at := map[key]int{}
	var out [][]backup
	for _, b := range backups {
		k := key{b.store, b.ns, b.kind, b.id}
		i, known := at[k]
		if !known {
			i, at[k] = len(out), len(out)
			out = append(out, nil)
		}
		out[i] = append(out[i], b)
	}
	names := collate.New(language.Und, collate.Numeric) // "vm2" goes before "vm10"
	name := func(group []backup) string {
		for _, b := range group {
			if b.name != "" {
				return b.name
			}
		}
		return group[0].id
	}
	slices.SortStableFunc(out, func(a, b []backup) int {
		x, y := a[0], b[0]
		return cmp.Or(names.CompareString(name(a), name(b)), loose.Compare(x.store, y.store), loose.Compare(x.ns, y.ns), loose.Compare(x.kind, y.kind), loose.Compare(x.id, y.id))
	})
	return out
}

type binding struct {
	Datastore string `json:"datastore"`
	Namespace string `json:"namespace"`
	VDC       string `json:"vdcId"`
	Name      string `json:"vdcName"`
	Tenant    string `json:"tenantName,omitempty"`
}

// bindingsOf tells which vDC each namespace belongs to. A tenant sees its own
// vDCs, without the name of the tenant.
func bindingsOf(c *api.Call, s server) ([]binding, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT n.datastore, n.namespace, v.id, v.name, CASE WHEN $2 THEN '' ELSE t.name END
		FROM vdc_pbs_namespaces n JOIN vdcs v ON v.id = n.vdc_id JOIN tenants t ON t.id = v.tenant_id
		WHERE n.pbs_connection_id = $1 AND (NOT $2 OR v.tenant_id = $3) ORDER BY n.datastore, n.namespace`, s.conn.ID, s.allowed != nil, c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[binding])
}
