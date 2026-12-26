// Package dnstest plays what package tenantdns talks to: the API of a PowerDNS
// server, and the name servers of the internet. It also starts a real PowerDNS
// when that is installed, so that one test asks both the same.
package dnstest

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Server is a PowerDNS server with the zones it was told to make.
type Server struct {
	URL, Key string

	mu     sync.Mutex
	zones  map[string]*Zone
	calls  []string
	broken bool
	down   bool
	silent bool
	next   fault
}

// fault is what happens to the next change.
type fault struct {
	kind   string // loseAnswer, loseRequest or refuse
	status int
	answer string
}

// Zone is a zone, with names as PowerDNS has them: in small letters, with a dot
// at the end.
type Zone struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Account string `json:"account"`
	Signed  bool   `json:"dnssec"`
	SOAEdit string `json:"soa_edit_api"`
	Sets    []Set  `json:"rrsets,omitempty"`
}

// Set is all records of one name and type.
type Set struct {
	Name     string    `json:"name"`
	Type     string    `json:"type"`
	TTL      int       `json:"ttl"`
	Records  []Record  `json:"records"`
	Comments []Comment `json:"comments"`
}

// Record is one record.
type Record struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

// Comment is what somebody wrote down about a set.
type Comment struct {
	Content string `json:"content"`
	Account string `json:"account"`
}

// New starts a server without zones.
func New(t *testing.T) *Server {
	s := &Server{Key: "pdns-secret", zones: map[string]*Zone{}}
	h := httptest.NewServer(s)
	t.Cleanup(h.Close)
	s.URL = h.URL
	return s
}

func dotted(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) + "." }

// Zone returns a copy of a zone, or nil.
func (s *Server) Zone(name string) *Zone {
	s.mu.Lock()
	defer s.mu.Unlock()
	z := s.zones[dotted(name)]
	if z == nil {
		return nil
	}
	out := *z
	out.Sets = slices.Clone(z.Sets)
	return &out
}

// Serial returns the number by which other name servers see that a zone has
// changed.
func (z Zone) Serial() int {
	if i := z.soa(); i >= 0 {
		n, _ := strconv.Atoi(strings.Fields(z.Sets[i].Records[0].Content)[2])
		return n
	}
	return 0
}

func (z Zone) soa() int {
	return slices.IndexFunc(z.Sets, func(s Set) bool { return s.Name == z.Name && s.Type == "SOA" && len(s.Records) > 0 })
}

// raise gives a zone the next serial, unless its setting for that is empty.
func (z *Zone) raise() {
	i := z.soa()
	if z.SOAEdit == "" || i < 0 {
		return
	}
	record := z.Sets[i].Records[0]
	fields := strings.Fields(record.Content)
	fields[2] = strconv.Itoa(z.Serial() + 1)
	record.Content = strings.Join(fields, " ")
	z.Sets[i].Records = []Record{record} // others may hold the old ones
}

// Put stores a zone as somebody does who works on the server itself. It has an
// SOA and a name server, unless it brings its own. As after pdnsutil, nothing
// raises its serial.
func (s *Server) Put(name, account string, sets ...Set) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name = dotted(name)
	z := &Zone{Name: name, Kind: "Native", Account: account}
	for _, r := range sets {
		r.Name = dotted(r.Name)
		z.Sets = append(z.Sets, r)
	}
	z.complete([]string{"ns1.prov.net."})
	s.zones[name] = z
}

// Alter changes the settings of a zone by hand.
func (s *Server) Alter(name string, how func(*Zone)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	how(s.zones[dotted(name)])
}

// Sign marks a zone as signed.
func (s *Server) Sign(name string) { s.Alter(name, func(z *Zone) { z.Signed = true }) }

// Change replaces a set by hand. Without records it deletes it.
func (s *Server) Change(zone, name, kind string, contents ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	z := s.zones[dotted(zone)]
	z.Sets = slices.DeleteFunc(z.Sets, func(r Set) bool { return r.Name == dotted(name) && r.Type == kind })
	if len(contents) == 0 {
		return
	}
	set := Set{Name: dotted(name), Type: kind, TTL: 300}
	for _, c := range contents {
		content, off := strings.CutPrefix(c, "off ")
		set.Records = append(set.Records, Record{content, off})
	}
	z.Sets = append(z.Sets, set)
}

// Contents returns the records of a set, in order. One that is off starts with
// "off ".
func (s *Server) Contents(zone, name, kind string) (out []string) {
	z := s.Zone(zone)
	if z == nil {
		return nil
	}
	for _, r := range z.Sets {
		if r.Name != dotted(name) || r.Type != kind {
			continue
		}
		for _, c := range r.Records {
			if c.Disabled {
				c.Content = "off " + c.Content
			}
			out = append(out, c.Content)
		}
	}
	slices.Sort(out)
	return out
}

// Drop deletes a zone by hand.
func (s *Server) Drop(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.zones, dotted(name))
}

// Calls returns the requests since the last time: the method, the path below
// the server, and the name of a zone that is made.
func (s *Server) Calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.calls
	s.calls = nil
	return out
}

func (s *Server) will(f fault) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next = f
}

// LoseAnswer does the next change, and breaks the connection instead of
// answering.
func (s *Server) LoseAnswer() { s.will(fault{kind: "loseAnswer"}) }

// LoseRequest breaks the connection of the next change and does nothing.
func (s *Server) LoseRequest() { s.will(fault{kind: "loseRequest"}) }

// Refuse answers the next change with an error.
func (s *Server) Refuse(status int, answer string) { s.will(fault{"refuse", status, answer}) }

// Broken has the list of zones end in the middle.
func (s *Server) Broken(is bool) { s.mu.Lock(); defer s.mu.Unlock(); s.broken = is }

// Down breaks every connection.
func (s *Server) Down(is bool) { s.mu.Lock(); defer s.mu.Unlock(); s.down = is }

// Silent takes every request and answers none, as a server that hangs.
func (s *Server) Silent(is bool) { s.mu.Lock(); defer s.mu.Unlock(); s.silent = is }

// maxBody is the largest request that PowerDNS takes when nobody told it
// otherwise.
const maxBody = 2 << 20

func plain(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, http.StatusText(status))
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, format string, args ...any) {
	answer(w, http.StatusUnprocessableEntity, map[string]string{"error": fmt.Sprintf(format, args...)})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.silent {
		s.mu.Unlock()
		_, _ = io.Copy(io.Discard, r.Body) // or nobody notices that the caller has left
		<-r.Context().Done()
		return
	}
	defer s.mu.Unlock()
	if s.down {
		panic(http.ErrAbortHandler)
	}
	if r.Header.Get("X-API-Key") != s.Key {
		plain(w, http.StatusUnauthorized)
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/api/v1/servers/localhost")
	if !ok {
		plain(w, http.StatusNotFound)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(raw) > maxBody {
		plain(w, http.StatusBadRequest)
		return
	}
	s.calls = append(s.calls, r.Method+" "+cmp.Or(path, "/")+made(r.Method, raw))
	if r.Method != http.MethodGet && s.next.kind != "" {
		f := s.next
		s.next = fault{}
		switch f.kind {
		case "refuse":
			w.WriteHeader(f.status)
			_, _ = io.WriteString(w, f.answer)
			return
		case "loseAnswer":
			s.answer(httptest.NewRecorder(), r, path, raw)
		}
		panic(http.ErrAbortHandler)
	}
	s.answer(w, r, path, raw)
}

func made(method string, raw []byte) string {
	var body struct{ Name string }
	if method != http.MethodPost || json.Unmarshal(raw, &body) != nil {
		return ""
	}
	return " " + body.Name
}

func (s *Server) answer(w http.ResponseWriter, r *http.Request, path string, raw []byte) {
	if path == "" {
		answer(w, http.StatusOK, map[string]string{"type": "Server", "id": "localhost", "daemon_type": "authoritative", "version": "4.8.3"})
		return
	}
	rest, ok := strings.CutPrefix(path, "/zones")
	if !ok {
		plain(w, http.StatusNotFound)
		return
	}
	if rest == "" {
		switch r.Method {
		case http.MethodGet:
			s.list(w)
		case http.MethodPost:
			s.create(w, raw)
		default:
			plain(w, http.StatusMethodNotAllowed)
		}
		return
	}
	name, export := strings.CutSuffix(strings.TrimPrefix(rest, "/"), "/export")
	z := s.zones[dotted(name)]
	if z == nil {
		plain(w, http.StatusNotFound)
		return
	}
	switch {
	case export && strings.Contains(r.Header.Get("Accept"), "application/json"):
		answer(w, http.StatusOK, map[string]string{"zone": z.file()})
	case export:
		w.Header().Set("Content-Type", "text/plain; charset=us-ascii")
		_, _ = io.WriteString(w, z.file())
	case r.Method == http.MethodGet:
		read(w, *z)
	case r.Method == http.MethodPatch:
		patch(w, z, raw)
	case r.Method == http.MethodPut:
		var body struct {
			Account *string
			SOAEdit *string `json:"soa_edit_api"`
		}
		if json.Unmarshal(raw, &body) != nil {
			plain(w, http.StatusBadRequest)
			return
		}
		if body.Account != nil {
			z.Account = *body.Account
		}
		if body.SOAEdit != nil {
			z.SOAEdit = *body.SOAEdit
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete:
		delete(s.zones, z.Name)
		w.WriteHeader(http.StatusNoContent)
	default:
		plain(w, http.StatusMethodNotAllowed)
	}
}

func (s *Server) list(w http.ResponseWriter) {
	// The list has less about a zone than the answer about it alone.
	type brief struct {
		Name    string `json:"name"`
		Kind    string `json:"kind"`
		Account string `json:"account"`
		Serial  int    `json:"serial"`
	}
	out := []brief{}
	for _, z := range s.zones {
		out = append(out, brief{z.Name, z.Kind, z.Account, z.Serial()})
	}
	slices.SortFunc(out, func(a, b brief) int { return strings.Compare(a.Name, b.Name) })
	if s.broken {
		raw, _ := json.Marshal(out)
		_, _ = w.Write(raw[:len(raw)*2/3])
		return
	}
	answer(w, http.StatusOK, out)
}

// longestAccount is what the tables of PowerDNS keep in PostgreSQL and MySQL.
const longestAccount = 40

func (s *Server) create(w http.ResponseWriter, raw []byte) {
	body := struct {
		Zone
		NameServers []string
	}{Zone: Zone{SOAEdit: "DEFAULT"}} // unless the request has another one, also an empty one
	if json.Unmarshal(raw, &body) != nil {
		plain(w, http.StatusBadRequest)
		return
	}
	z := body.Zone
	for _, name := range append([]string{z.Name}, body.NameServers...) {
		if !strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
			refuse(w, "DNS Name '%s' is not canonical", name)
			return
		}
	}
	z.Name = dotted(z.Name)
	if s.zones[z.Name] != nil {
		plain(w, http.StatusConflict)
		return
	}
	if len(z.Account) > longestAccount {
		answer(w, http.StatusInternalServerError, map[string]string{"error": "value too long for type character varying(40)"})
		return
	}
	for i := range z.Sets {
		z.Sets[i].Name = dotted(z.Sets[i].Name)
	}
	z.complete(body.NameServers)
	s.zones[z.Name] = &z
	answer(w, http.StatusCreated, z)
}

// complete adds what every zone has.
func (z *Zone) complete(nameServers []string) {
	has := func(kind string) bool {
		return slices.ContainsFunc(z.Sets, func(s Set) bool { return s.Name == z.Name && s.Type == kind })
	}
	if !has("SOA") {
		z.Sets = append(z.Sets, Set{Name: z.Name, Type: "SOA", TTL: 3600, Records: []Record{{Content: "a.misconfigured.dns.server.invalid. hostmaster." + z.Name + " 1 10800 3600 604800 3600"}}})
	}
	if !has("NS") {
		set := Set{Name: z.Name, Type: "NS", TTL: 3600}
		for _, ns := range nameServers {
			set.Records = append(set.Records, Record{Content: ns})
		}
		z.Sets = append(z.Sets, set)
	}
}

// read answers with a whole zone. As the real one it keeps no order.
func read(w http.ResponseWriter, z Zone) {
	sets := []Set{}
	for _, r := range slices.Backward(z.Sets) {
		r.Records, r.Comments = slices.Clone(r.Records), append([]Comment{}, r.Comments...)
		slices.Reverse(r.Records)
		sets = append(sets, r)
	}
	z.Sets = nil
	answer(w, http.StatusOK, struct {
		Zone
		Sets []Set `json:"rrsets"`
	}{z, sets})
}

func (z *Zone) file() string {
	var lines []string
	for _, s := range z.Sets {
		for _, r := range s.Records {
			if !r.Disabled {
				lines = append(lines, fmt.Sprintf("%s\t%d\tIN\t%s\t%s\n", s.Name, s.TTL, s.Type, r.Content))
			}
		}
	}
	slices.Sort(lines)
	return strings.Join(lines, "")
}

func patch(w http.ResponseWriter, z *Zone, raw []byte) {
	var body struct {
		RRSets []struct {
			Set
			ChangeType string
			Comments   *[]Comment
		}
	}
	if json.Unmarshal(raw, &body) != nil {
		plain(w, http.StatusBadRequest)
		return
	}
	next := slices.Clone(z.Sets)
	for _, c := range body.RRSets {
		c.Name = strings.ToLower(c.Name)
		at := fmt.Sprintf("RRset %s IN %s", c.Name, c.Type)
		if c.Name != z.Name && !strings.HasSuffix(c.Name, "."+z.Name) {
			refuse(w, "%s: Name is out of zone", at)
			return
		}
		same := func(s Set) bool { return s.Name == c.Name && s.Type == c.Type }
		set := c.Set
		if i := slices.IndexFunc(next, same); i >= 0 {
			set.Comments = next[i].Comments
		}
		if c.Comments != nil {
			set.Comments = *c.Comments
		}
		next = slices.DeleteFunc(next, same)
		if c.ChangeType == "DELETE" || len(c.Records) == 0 {
			continue
		}
		if wrong := check(set, next); wrong != "" {
			refuse(w, "%s", wrong)
			return
		}
		next = append(next, set)
	}
	z.Sets = next
	z.raise()
	w.WriteHeader(http.StatusNoContent)
}

func on(r Record) bool { return !r.Disabled }

// check returns why PowerDNS does not take a set, or "".
func check(set Set, others []Set) string {
	at := fmt.Sprintf("RRset %s IN %s", set.Name, set.Type)
	if slices.ContainsFunc(set.Records, on) {
		for _, o := range others {
			if o.Name == set.Name && (o.Type == "CNAME") != (set.Type == "CNAME") && slices.ContainsFunc(o.Records, on) {
				return at + ": Conflicts with pre-existing RRset"
			}
		}
	}
	if set.Type == "CNAME" && len(set.Records) > 1 {
		return at + " has more than one record"
	}
	for i, r := range set.Records {
		if slices.Contains(set.Records[:i], r) {
			return fmt.Sprintf(`Duplicate record in %s with content "%s"`, at, r.Content)
		}
		if wrong := misread(set.Type, r.Content); wrong != "" {
			return fmt.Sprintf("Record %s/%s '%s': %s", set.Name, set.Type, r.Content, wrong)
		}
	}
	return ""
}

// misread returns what is wrong with the content of a record, as far as the
// tests need it.
func misread(kind, content string) string {
	bad := ""
	switch kind {
	case "A", "AAAA":
		if ip, err := netip.ParseAddr(content); err != nil || ip.Is4() != (kind == "A") {
			return "Parsing record content (try 'pdnsutil check-zone'): unable to parse IP address"
		}
	case "CNAME", "NS", "MX", "SRV":
		if !strings.HasSuffix(content, ".") {
			bad = content + "."
		}
	case "TXT":
		if len(content) < 2 || content[0] != '"' || content[len(content)-1] != '"' {
			bad = `"` + content + `"`
		}
	}
	if bad != "" {
		return "Not in expected format (parsed as '" + bad + "')"
	}
	return ""
}
