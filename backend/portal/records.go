package portal

import (
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// The records of a domain. All records of one name and type are a set, which is
// written whole. So a form has all of them, one in each line, and carries the digest
// of what it was made from. When somebody else was faster, it comes back with what
// sending it would change now.

// setPages belong to the area of the domains.
func setPages() []page {
	one, set := "GET "+zoneRoute, "GET "+setRoute
	return []page{
		{at: "{vdc}/{zone}/records/new", show: askRecord, send: makeRecord, asks: []string{one, set, "PUT " + setRoute}},
		{at: "{vdc}/{zone}/records/{type}/{name}", show: askSet, send: changeSet, asks: []string{one, set, "PUT " + setRoute}},
		{at: "{vdc}/{zone}/records/{type}/{name}/delete", show: askSetGone, send: deleteSet, asks: []string{one, set, "DELETE " + setRoute}},
	}
}

// recordKind is a type of record that people can write, in words for who does not
// know DNS.
type recordKind struct{ of, brief, is, label, hint string }

var recordKinds = []recordKind{
	{"A", "address", "The IPv4 address of a machine. Most names need this one.", "IPv4 addresses", "Such as 203.0.113.10. One in each line."},
	{"AAAA", "address", "The IPv6 address of a machine.", "IPv6 addresses", "Such as 2001:db8::10. One in each line."},
	{"CNAME", "alias", "The name of a server elsewhere, which this name stands for. It has no other records then.", "Name of the server", "The whole name, such as shop.example.com."},
	{"MX", "mail", "Who takes the mail.", "Mail servers", "A number and a server in each line, such as 10 mail.example.com. The lowest number is tried first."},
	{"TXT", "text", "A text, such as for SPF or DKIM, or one that proves something to a service.", "Texts", "One in each line, without quotes around it."},
	{"SRV", "service", "Where a service is, for programs that ask for it.", "Servers", "Priority, weight, port and server in each line, such as 10 5 443 www.example.com."},
	{"CAA", "certificates", "Who may make certificates for the name.", "Rules", "One in each line, such as 0 issue \"letsencrypt.org\"."},
	{"NS", "name servers", "Gives the name and everything below it to other name servers.", "Name servers", "One in each line, such as ns1.example.com."},
}

func kindOf(of string) recordKind {
	if i := slices.IndexFunc(recordKinds, func(k recordKind) bool { return k.of == of }); i >= 0 {
		return recordKinds[i]
	}
	return recordKind{of: of, brief: map[string]string{"SOA": "the domain"}[of]}
}

// field is where people type the records.
func (k recordKind) field(name, value string) ui.Field {
	f := ui.Field{Name: name, Label: k.label, Hint: k.hint, Value: value, Mono: true, Lines: 4, Complete: "off"}
	if k.of == "CNAME" {
		f.Lines = 0
	}
	return f
}

func ttlField(now int) ui.Field {
	f := ui.Field{Name: "ttl", Label: "Kept for (TTL)", Digits: true, Complete: "off", Hint: "How many seconds others keep an answer before they ask again. 300 are 5 minutes, and 3600 an hour. You can leave this empty."}
	if now > 0 {
		f.Value, f.Hint = strconv.Itoa(now), "How many seconds others keep an answer before they ask again. 300 are 5 minutes, and 3600 an hour."
	}
	return f
}

// recordSet is all records of one name and type.
type recordSet struct {
	Name     string // without the domain, @ for the domain itself
	Type     string
	TTL      int
	Records  []string
	Off      []string // switched off on the DNS server
	Writable bool
	Why      string // it is not
	Warning  string // about an address that somebody else can have
	Follows  *followed
	Seen     string // stands for the set as it is
}

func (r recordSet) at(v *visit, d domain, more ...string) string {
	return d.at(v, append([]string{"records", r.Type, r.Name}, more...)...)
}

// hasOwn reports whether there is a record that is not the provider's.
func hasOwn(sets []recordSet) bool {
	return slices.ContainsFunc(sets, func(r recordSet) bool { return r.Type != "SOA" && !(r.Type == "NS" && r.Name == "@") })
}

func (r recordSet) isThere() bool { return len(r.Records)+len(r.Off) > 0 }

// whole is the name as others ask for it.
func (r recordSet) whole(d domain) string {
	if r.Name == "@" {
		return d.Shown
	}
	return r.Name + "." + d.Shown
}

// called is what a sentence says of it: "the A records of www.example.org".
func (r recordSet) called(d domain) string {
	if r.Type == "CNAME" {
		return "the alias " + r.whole(d)
	}
	return "the " + r.Type + " records of " + r.whole(d)
}

// done says what was done with it: “The A records of www.example.org are written.”
func (r recordSet) done(d domain, what string) string {
	is := " are "
	if r.Type == "CNAME" {
		is = " is "
	}
	return "T" + strings.TrimPrefix(r.called(d), "t") + is + what + "."
}

// stays says why nobody changes it here, or "". A form has one record in each line, and
// would take a text with a line break for two.
func (r recordSet) stays() string {
	switch {
	case !r.Writable:
		return r.Why
	case slices.ContainsFunc(slices.Concat(r.Records, r.Off), func(text string) bool { return strings.ContainsFunc(text, unicode.IsControl) }):
		return "One of these texts has a line break, so they cannot be changed here. You can delete them."
	}
	return ""
}

// noText stands for an empty text, which nobody would see.
const noText = `""`

// shown are the records as a page has them.
func (r recordSet) shown() []string {
	out := slices.Clone(r.Records)
	for i, text := range out {
		if text == "" {
			out[i] = noText
		}
	}
	return out
}

func (r recordSet) lines() string { return strings.Join(r.shown(), "\n") }

// kept is how long others may still have the old answer.
func (r recordSet) kept() string { return span(time.Duration(r.TTL) * time.Second) }

// sets returns the records of a domain. The domain comes back with what was found out
// about it by that.
func (v *visit) sets(d domain) ([]recordSet, domain, *problem) {
	answer, no := ask[struct{ Sets []recordSet }](v, get(d.route(v, "/records")...))
	found := &struct{ Code string }{}
	if no != nil {
		found.Code = no.code
	}
	if was := (domain{Problem: found}); was.isLost() {
		d.Problem = found
	} else if no == nil && d.isLost() {
		d.Problem = nil
	}
	return answer.Sets, d, no.back(v, d.link(v))
}

// mostSets is how many sets a page shows.
const mostSets = 100

// found is one page of the sets that have what somebody looks for.
type found struct {
	sets     []recordSet
	all      int // that fit
	page     int
	searches bool // there are enough to look for one
}

func (v *visit) find(sets []recordSet) found {
	q := strings.ToLower(strings.TrimSpace(v.query("q")))
	out := found{searches: q != "" || len(sets) > 20}
	fit := slices.DeleteFunc(slices.Clone(sets), func(r recordSet) bool {
		return !strings.Contains(strings.ToLower(r.Name+" "+r.Type+" "+strings.Join(r.Records, " ")+" "+strings.Join(r.Off, " ")), q)
	})
	out.all = len(fit)
	page, _ := strconv.Atoi(v.query("page"))
	out.page = min(max(page, 1), (len(fit)+mostSets-1)/mostSets)
	if from := (out.page - 1) * mostSets; from >= 0 {
		out.sets = fit[from:min(from+mostSets, len(fit))]
	}
	return out
}

func askRecord(v *visit) templ.Component {
	d, no := v.domainToChange()
	if no != nil {
		return v.failed(no)
	}
	if d.State != "active" {
		return v.goTo(d.at(v))
	}
	v.title = "New record"
	return newRecordPage(v, d)
}

// recordSentences are what the routes say about records, at the field that has them.
func recordSentences(field string) []reading {
	return []reading{
		{like: regexp.MustCompile(`^Give the name of the record`), fields: []string{"name"}, say: "Write a name such as www, or @ for the domain itself."},
		{like: regexp.MustCompile(`^Give the name without the domain`), fields: []string{"name"}, say: "Write the name without the domain at its end, such as www, or @ for the domain itself."},
		{like: regexp.MustCompile(`^(".*" is no name for a record of the type \w+)$`), fields: []string{"name"}, say: "$1."},
		{like: regexp.MustCompile(`^The domain itself cannot be an alias`), fields: []string{"name"}, say: "The domain itself cannot be an alias.", do: "Give it an address, or make the alias for a name below it."},
		{like: regexp.MustCompile(`^(The TTL is between .*)$`), fields: []string{"ttl"}, say: "$1."},
		{like: regexp.MustCompile(`(?s)^(".*" is (?:not|there) .*)$`), fields: []string{field}, say: "$1."},
		{like: regexp.MustCompile(`^(\S+ is not the address of a machine|A text .*|There can be \d+ records .*|A name has one alias at most.*)$`), fields: []string{field}, say: "$1."},
		{like: regexp.MustCompile(`^Give at least one record`), fields: []string{field}, say: "Write at least one."},
	}
}

// values reads the lines that somebody typed. Spaces around a record mean nothing, and
// quotes around a text would be a part of it, which nobody wants who copied it with
// them. What is there already stays as it is.
func (v *visit) values(of, field string, now []string) ([]string, *problem) {
	out := []string{}
	for line := range strings.SplitSeq(v.lines(field), "\n") {
		text := strings.TrimSpace(line)
		switch {
		case text == "" && !slices.Contains(now, line) || line == "":
			continue
		case slices.Contains(now, line):
			text = line
		case of != "TXT":
		case text == noText:
			text = ""
		case len(text) > 1 && strings.HasPrefix(text, `"`) && strings.HasSuffix(text, `"`):
			return nil, wrongField(field, "Write the text without the quotes around it. They would become a part of it.")
		}
		out = append(out, text)
	}
	if len(out) == 0 {
		return nil, wrongField(field, "Write at least one.")
	}
	return out, nil
}

// ttl reads the field for it. Without one, the route keeps the one of now, or takes the
// usual.
func (v *visit) ttl() (int, *problem) {
	text := strings.TrimSpace(v.typed("ttl"))
	if text == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 {
		return 0, wrongField("ttl", "Write a whole number of seconds, such as 3600.")
	}
	return n, nil
}

// readSet asks for one set, which is empty when there is none.
func (v *visit) readSet(d domain, of, name string) (recordSet, *problem) {
	return ask[recordSet](v, get(d.route(v, "/records/", of, "/", name)...))
}

func makeRecord(v *visit) templ.Component {
	d, no := v.domainToChange()
	if no != nil {
		return v.failed(no)
	}
	of, name := v.typed("type"), strings.TrimSpace(v.typed("name"))
	switch {
	case kindOf(of).label == "":
		return v.again(wrongField("type", "Choose one."))
	case strings.Trim(name, ".") == "":
		return v.again(wrongField("name", "Write a name such as www, or @ for the domain itself."))
	}
	values, no := v.values(of, of, nil)
	ttl, wrong := v.ttl()
	if no == nil {
		no = wrong
	}
	if no != nil {
		return v.again(no)
	}
	set, no := v.readSet(d, of, name)
	if no != nil {
		return v.again(no.read(recordSentences(of)).back(v, d.link(v)))
	}
	if set.stays() != "" {
		return v.again(&problem{status: http.StatusConflict, sure: true, say: set.stays()})
	}
	if set.isThere() {
		return v.addTo(d, set, values, ttl)
	}
	return v.write(d, set, set.Seen, values, ttl, of)
}

// addTo shows the form for a set that is there already, with the new records added.
// Written over the others, those would be gone.
func (v *visit) addTo(d domain, set recordSet, values []string, ttl int) templ.Component {
	v.title, v.status = "Change "+set.called(d), http.StatusConflict
	all, first := set, ui.Note{Kind: ui.Care, Title: "There are such records already.", Text: "Yours stand below them. Nothing is written yet.", New: true}
	if set.Type == "CNAME" { // a name has one
		all.Records, first.Title, first.Text = nil, "There is an alias already.", "Yours would take its place. Nothing is written yet."
	}
	for _, text := range values {
		if !slices.Contains(all.Records, text) {
			all.Records = append(slices.Clip(all.Records), text)
		}
	}
	if ttl > 0 {
		all.TTL = ttl
	}
	return setPage(v, d, set, setForm{
		records: kindOf(set.Type).field("records", all.lines()), ttl: ttlField(all.TTL), changes: set.changes(all.Records, all.TTL),
		first: first,
	})
}

// setForm is the form for a set. changes says what it would do to the set of now.
type setForm struct {
	records, ttl ui.Field
	changes      ui.Changes
	first        ui.Note
}

// theSet returns the set that a page is about, for who may change it.
func (v *visit) theSet() (domain, recordSet, *problem) {
	return v.setUnless(func(set recordSet) *problem {
		if set.Writable {
			return nil
		}
		return &problem{status: http.StatusForbidden, kind: asPage, sure: true, say: set.Why}
	})
}

// setUnless returns the set of the address, unless something keeps it from being changed.
func (v *visit) setUnless(why func(recordSet) *problem) (domain, recordSet, *problem) {
	d, no := v.domainToChange()
	if no != nil {
		return d, recordSet{}, no
	}
	set, no := v.readSet(d, v.param("type"), v.param("name"))
	if no == nil {
		no = why(set)
	}
	return d, set, no.back(v, d.link(v))
}

func (r recordSet) gone(v *visit, d domain) *problem {
	return &problem{status: http.StatusNotFound, kind: asPage, say: "There are no such records.", link: d.link(v)}
}

func askSet(v *visit) templ.Component {
	d, set, no := v.theSet()
	if no == nil && set.stays() != "" {
		no = &problem{status: http.StatusForbidden, kind: asPage, sure: true, say: set.stays(), link: d.link(v)}
	}
	if no == nil && !set.isThere() && v.no == nil {
		no = set.gone(v, d)
	}
	if no != nil {
		return v.failed(no)
	}
	v.title = "Change " + set.called(d)
	f := setForm{records: kindOf(set.Type).field("records", set.lines()), ttl: v.field(ttlField(set.TTL))}
	if v.no != nil && v.no.kind == asChanged {
		if values, wrong := v.values(set.Type, "records", set.Records); wrong == nil {
			ttl, _ := v.ttl()
			f.changes = set.changes(values, ttl)
		}
		f.records.Value = v.typed("records") // the changes say what is there now
	}
	f.records = v.field(f.records)
	return setPage(v, d, set, f)
}

// changes says what comes and goes when records are written in the place of a set.
func (r recordSet) changes(values []string, ttl int) (out ui.Changes) {
	alike := func(a, b string) bool {
		return a == b || r.Type != "TXT" && strings.EqualFold(strings.TrimSuffix(strings.Join(strings.Fields(a), " "), "."), b)
	}
	for _, now := range r.Records {
		if !slices.ContainsFunc(values, func(text string) bool { return alike(text, now) }) {
			out = append(out, ui.Change{Is: templ.Join(ui.Mono(now), ui.Text(" goes")), Sign: ui.Goes})
		}
	}
	for _, text := range values {
		if !slices.ContainsFunc(r.Records, func(now string) bool { return alike(text, now) }) {
			out = append(out, ui.Change{Is: templ.Join(ui.Mono(text), ui.Text(" comes"))})
		}
	}
	if ttl > 0 && r.isThere() && ttl != r.TTL {
		out = append(out, ui.Change{Is: ui.Text("Others keep it for " + strconv.Itoa(ttl) + " seconds and not " + strconv.Itoa(r.TTL))})
	}
	return out
}

func changeSet(v *visit) templ.Component {
	d, set, no := v.theSet()
	if no != nil {
		return v.failed(no)
	}
	values, no := v.values(set.Type, "records", set.Records)
	ttl, wrong := v.ttl()
	if no == nil {
		no = wrong
	}
	if no != nil {
		return v.again(no)
	}
	return v.write(d, set, v.typed("seen"), values, ttl, "records")
}

// write puts records in the place of a set. seen is the digest of what the person saw,
// and field where they typed.
func (v *visit) write(d domain, set recordSet, seen string, values []string, ttl int, field string) templ.Component {
	wish := struct {
		TTL     int      `json:"ttl,omitempty"`
		Records []string `json:"records"`
		Seen    string   `json:"seen"`
	}{ttl, values, seen}
	written, no := ask[recordSet](v, put(d.route(v, "/records/", set.Type, "/", set.Name)...).with(wish))
	if no != nil {
		return v.again(no.read(recordSentences(field)).back(v, d.link(v)))
	}
	if written.Seen == seen {
		return v.done(d.at(v), "This is how it was already.", "Nothing was changed.")
	}
	more := ""
	if set.isThere() {
		more = "Others may have the old answer for up to " + set.kept() + "."
	}
	return v.done(d.at(v), set.done(d, "written"), more)
}

func askSetGone(v *visit) templ.Component {
	d, set, no := v.theSet()
	if no == nil && !set.isThere() {
		no = set.gone(v, d)
	}
	if no != nil {
		return v.failed(no)
	}
	v.title = "Delete " + set.called(d)
	return setGonePage(v, d, set)
}

func deleteSet(v *visit) templ.Component {
	d, set, no := v.theSet()
	if no != nil {
		return v.failed(no)
	}
	if _, no := ask[none](v, del(d.route(v, "/records/", set.Type, "/", set.Name)...).where("seen", v.typed("seen"))); no != nil {
		return v.again(no.back(v, d.link(v)))
	}
	return v.done(d.at(v), set.done(d, "deleted"), "Others may have the old answer for up to "+set.kept()+".")
}
