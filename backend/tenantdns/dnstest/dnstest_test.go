package dnstest

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const mark = "pxc-aaaaaaaaaaaaaaaaaaaaaaaa"

func set(name, kind string, records ...string) string {
	var all []string
	for _, r := range records {
		content, off := strings.CutPrefix(r, "off ")
		all = append(all, `{"content":`+text(content)+`,"disabled":`+map[bool]string{true: "true", false: "false"}[off]+`}`)
	}
	return `{"rrsets":[{"name":"` + name + `","type":"` + kind + `","ttl":300,"changetype":"REPLACE","records":[` + strings.Join(all, ",") + `]}]}`
}

func text(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}

// exchanges are what the client of package tenantdns relies on. The stand-in and
// a real server give the same answers. has and hasNot are parts of the answer,
// in the form of tidy. A method that ends in - goes out with another key, and one
// that ends in + takes JSON.
var exchanges = []struct {
	what, method, path, body string
	status                   int
	has, hasNot              []string
}{
	{"the server", "GET", "", "", 200, []string{`"version":"`}, nil},
	{"no zones", "GET", "/zones?dnssec=false", "", 200, []string{`[]`}, nil},
	{"a zone that is not there", "GET", "/zones/example.org.", "", 404, []string{"Not Found"}, nil},
	{"make a zone", "POST", "/zones", `{"name":"example.org.","kind":"Native","account":"` + mark + `","nameservers":["ns1.prov.net.","ns2.prov.net."],"soa_edit_api":"DEFAULT",
		"rrsets":[{"name":"example.org.","type":"SOA","ttl":3600,"records":[{"content":"ns1.prov.net. hostmaster.prov.net. 0 10800 3600 604800 3600","disabled":false}]}]}`, 201,
		[]string{`"account":"` + mark + `"`, `"kind":"Native"`, `"name":"example.org."`, `"dnssec":false`, `"content":"ns1.prov.net. hostmaster.prov.net. <serial> 10800 3600 604800 3600"`, `"content":"ns2.prov.net."`}, nil},
	{"make it again", "POST", "/zones", `{"name":"example.org.","kind":"Native","nameservers":["ns1.prov.net."]}`, 409, []string{"Conflict"}, nil},
	{"make it in capitals", "POST", "/zones", `{"name":"Example.ORG.","kind":"Native","nameservers":["ns1.prov.net."]}`, 409, []string{"Conflict"}, nil},
	{"a name without its dot", "POST", "/zones", `{"name":"example.com","kind":"Native","nameservers":["ns1.prov.net."]}`, 422, []string{`is not canonical`}, nil},
	{"a name server without its dot", "POST", "/zones", `{"name":"example.com.","kind":"Native","nameservers":["ns1.prov.net"]}`, 422, []string{`is not canonical`}, nil},
	{"a zone without an SOA", "POST", "/zones", `{"name":"plain.org.","kind":"Master","nameservers":["ns1.prov.net."]}`, 201, []string{`a.misconfigured.dns.server.invalid.`, `"account":""`, `"kind":"Master"`}, nil},
	{"a zone below another", "POST", "/zones", `{"name":"below.example.org.","kind":"Native","nameservers":["ns1.prov.net."]}`, 201, nil, nil},
	{"the list", "GET", "/zones?dnssec=false", "", 200, []string{`"name":"below.example.org."`, `"name":"plain.org."`, `"kind":"Master"`, `"account":"` + mark + `"`}, []string{`"rrsets"`, `"dnssec"`, `"soa_edit_api"`}},
	{"an answer to another key", "GET-", "/zones", "", 401, []string{"Unauthorized"}, nil},

	{"a set", "PATCH", "/zones/example.org.", set("www.example.org.", "A", "192.0.2.1", "off 192.0.2.2"), 204, nil, nil},
	{"read the zone", "GET", "/zones/example.org.", "", 200,
		[]string{`{"content":"192.0.2.1","disabled":false}`, `{"content":"192.0.2.2","disabled":true}`, `"ttl":300`, `"account":"` + mark + `"`, `"type":"SOA"`}, nil},
	{"an alias beside it", "PATCH", "/zones/example.org.", set("www.example.org.", "CNAME", "other.example.net."), 422, []string{"Conflicts with pre-existing RRset"}, nil},
	{"an alias", "PATCH", "/zones/example.org.", set("alias.example.org.", "CNAME", "other.example.net."), 204, nil, nil},
	{"an address beside the alias", "PATCH", "/zones/example.org.", set("alias.example.org.", "A", "192.0.2.1"), 422, []string{"Conflicts with pre-existing RRset"}, nil},
	{"an alias beside an address that is off", "PATCH", "/zones/example.org.", set("half.example.org.", "A", "off 192.0.2.1"), 204, nil, nil},
	{"and the alias", "PATCH", "/zones/example.org.", set("half.example.org.", "CNAME", "other.example.net."), 204, nil, nil},
	{"an alias without its dot", "PATCH", "/zones/example.org.", set("dot.example.org.", "CNAME", "other.example.net"), 422, []string{"Not in expected format"}, nil},
	{"no address", "PATCH", "/zones/example.org.", set("bad.example.org.", "A", "192.0.2.300"), 422, []string{"unable to parse IP address"}, nil},
	{"one address twice", "PATCH", "/zones/example.org.", set("bad.example.org.", "A", "192.0.2.1", "192.0.2.1"), 422, []string{"Duplicate record"}, nil},
	{"a text without quotes", "PATCH", "/zones/example.org.", set("bad.example.org.", "TXT", "hello"), 422, []string{"Not in expected format"}, nil},
	{"a set of another zone", "PATCH", "/zones/example.org.", set("www.example.com.", "A", "192.0.2.1"), 422, []string{"Name is out of zone"}, nil},
	{"a text", "PATCH", "/zones/example.org.", set("text.example.org.", "TXT", `"a\"b\\c" "d"`, `"\195\164\001"`), 204, nil, nil},
	{"read the text", "GET", "/zones/example.org.", "", 200, []string{text(`"a\"b\\c" "d"`), text(`"\195\164\001"`)}, nil},
	{"a zone that is not there, changed", "PATCH", "/zones/example.net.", set("www.example.net.", "A", "192.0.2.1"), 404, []string{"Not Found"}, nil},

	{"a comment", "PATCH", "/zones/example.org.", `{"rrsets":[{"name":"note.example.org.","type":"A","ttl":300,"changetype":"REPLACE","records":[{"content":"192.0.2.1","disabled":false}],"comments":[{"content":"ask Bob","account":"bob"}]}]}`, 204, nil, nil},
	{"a change that names no comment", "PATCH", "/zones/example.org.", set("note.example.org.", "A", "192.0.2.2"), 204, nil, nil},
	{"the comment is still there", "GET", "/zones/example.org.", "", 200, []string{`"content":"ask Bob"`, `"name":"note.example.org.","records":[{"content":"192.0.2.2","disabled":false}]`}, nil},
	{"delete a set", "PATCH", "/zones/example.org.", `{"rrsets":[{"name":"note.example.org.","type":"A","changetype":"DELETE"}]}`, 204, nil, nil},
	{"delete it again", "PATCH", "/zones/example.org.", `{"rrsets":[{"name":"note.example.org.","type":"A","changetype":"DELETE"}]}`, 204, nil, nil},
	{"it is gone with its comment", "GET", "/zones/example.org.", "", 200, nil, []string{"ask Bob", "note.example.org."}},

	{"the file", "GET", "/zones/example.org./export", "", 200, []string{"www.example.org.\t300\tIN\tA\t192.0.2.1\n", "example.org.\t3600\tIN\tNS\tns1.prov.net.\n"}, []string{"192.0.2.2"}},
	{"the file, for who takes JSON", "GET+", "/zones/example.org./export", "", 200, []string{`{"zone":"`, `alias.example.org.\t300\tIN\tCNAME\tother.example.net.\n`}, nil},
	{"another mark", "PUT", "/zones/plain.org.", `{"account":"` + mark + `"}`, 204, nil, nil},
	{"which leaves the rest", "GET", "/zones/plain.org.", "", 200, []string{`"account":"` + mark + `"`, `"kind":"Master"`, `"soa_edit_api":"DEFAULT"`, `"content":"ns1.prov.net."`}, nil},
	{"a mark for no zone", "PUT", "/zones/example.net.", `{"account":"` + mark + `"}`, 404, []string{"Not Found"}, nil},
	{"delete a zone", "DELETE", "/zones/example.org.", "", 204, nil, nil},
	{"delete it again", "DELETE", "/zones/example.org.", "", 404, []string{"Not Found"}, nil},
	{"the zone below stays", "GET", "/zones/below.example.org.", "", 200, nil, nil},
}

// ask sends a request to a server and returns the answer with the order and the
// serial taken out.
func ask(t *testing.T, at, key, method, path, body string) (int, string) {
	t.Helper()
	method, json := strings.CutSuffix(method, "+")
	r, err := http.NewRequestWithContext(t.Context(), method, at+"/api/v1/servers/localhost"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("X-API-Key", key)
	if json {
		r.Header.Set("Accept", "application/json")
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, tidy(raw)
}

func tidy(raw []byte) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	if o, ok := v.(map[string]any); ok && o["rrsets"] != nil {
		for _, s := range o["rrsets"].([]any) {
			s := s.(map[string]any)
			for _, r := range s["records"].([]any) {
				if r := r.(map[string]any); s["type"] == "SOA" {
					fields := strings.Fields(r["content"].(string))
					fields[2] = "<serial>"
					r["content"] = strings.Join(fields, " ")
				}
			}
		}
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return strings.TrimSpace(out.String())
}

func talk(t *testing.T, at, key string) {
	for _, x := range exchanges {
		with := key
		method, wrong := strings.CutSuffix(x.method, "-")
		if wrong {
			with = "another key"
		}
		status, answer := ask(t, at, with, method, x.path, x.body)
		if status != x.status {
			t.Errorf("%s: %d %s, want %d", x.what, status, answer, x.status)
			continue
		}
		for _, want := range x.has {
			if !strings.Contains(answer, want) {
				t.Errorf("%s: %s\nhas no %s", x.what, answer, want)
			}
		}
		for _, bad := range x.hasNot {
			if strings.Contains(answer, bad) {
				t.Errorf("%s: %s\nhas %s", x.what, answer, bad)
			}
		}
	}
}

// serials looks at the number by which other name servers see that a zone has
// changed. PowerDNS only raises it when the zone has a setting for that. One that
// pdnsutil makes has none.
func serials(t *testing.T, at, key string) {
	t.Helper()
	send := func(want int, method, path, body string) string {
		t.Helper()
		status, answer := ask(t, at, key, method, path, body)
		if status != want {
			t.Fatalf("%s %s: %d %s", method, path, status, answer)
		}
		return answer
	}
	serial := func() int {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), "GET", at+"/api/v1/servers/localhost/zones/still.org.", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("X-API-Key", key)
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var z Zone
		if err := json.NewDecoder(res.Body).Decode(&z); err != nil {
			t.Fatal(err)
		}
		return z.Serial()
	}
	if answer := send(201, "POST", "/zones", `{"name":"still.org.","kind":"Master","nameservers":["ns1.prov.net."],"soa_edit_api":""}`); !strings.Contains(answer, `"soa_edit_api":""`) {
		t.Errorf("the zone is %s", answer)
	}
	before := serial()
	send(204, "PATCH", "/zones/still.org.", set("a.still.org.", "A", "192.0.2.1"))
	if now := serial(); now != before {
		t.Errorf("without the setting the serial went from %d to %d", before, now)
	}
	send(204, "PUT", "/zones/still.org.", `{"account":"`+mark+`","soa_edit_api":"DEFAULT"}`)
	if answer := send(200, "GET", "/zones/still.org.", ""); !strings.Contains(answer, `"soa_edit_api":"DEFAULT"`) || !strings.Contains(answer, mark) || !strings.Contains(answer, "192.0.2.1") {
		t.Errorf("the zone is %s", answer)
	}
	for _, address := range []string{"192.0.2.2", "192.0.2.3"} {
		before = serial()
		send(204, "PATCH", "/zones/still.org.", set("a.still.org.", "A", address))
		if now := serial(); now <= before {
			t.Errorf("the serial went from %d to %d", before, now)
		}
	}
}

func TestStandIn(t *testing.T) {
	s := New(t)
	talk(t, s.URL, s.Key)
	serials(t, s.URL, s.Key)

	t.Run("a mark that is too long", func(t *testing.T) {
		// SQLite takes it. PostgreSQL and MySQL do not.
		if status, answer := ask(t, s.URL, s.Key, "POST", "/zones", `{"name":"long.org.","kind":"Native","account":"`+strings.Repeat("a", 41)+`","nameservers":["ns1.prov.net."]}`); status != 500 {
			t.Errorf("%d %s", status, answer)
		}
	})
	t.Run("a lost answer", func(t *testing.T) {
		post := func(name string) error {
			r, err := http.NewRequestWithContext(t.Context(), "POST", s.URL+"/api/v1/servers/localhost/zones", strings.NewReader(`{"name":"`+name+`","kind":"Native","nameservers":["ns1.prov.net."]}`))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("X-API-Key", s.Key)
			res, err := http.DefaultClient.Do(r)
			if err == nil {
				_ = res.Body.Close()
			}
			return err
		}
		s.LoseAnswer()
		if err := post("lost.org."); err == nil || s.Zone("lost.org") == nil {
			t.Errorf("the zone is %v after %v", s.Zone("lost.org"), err)
		}
		s.LoseRequest()
		if err := post("never.org."); err == nil || s.Zone("never.org") != nil {
			t.Errorf("the zone is %v after %v", s.Zone("never.org"), err)
		}
		if err := post("after.org."); err != nil || s.Zone("after.org") == nil {
			t.Errorf("the next one: %v", err)
		}
	})
	t.Run("a list that breaks off", func(t *testing.T) {
		s.Broken(true)
		defer s.Broken(false)
		if status, answer := ask(t, s.URL, s.Key, "GET", "/zones", ""); status != 200 || json.Valid([]byte(answer)) || !strings.HasPrefix(answer, "[{") {
			t.Errorf("%d %s", status, answer)
		}
	})
	if calls := s.Calls(); !slices.Contains(calls, "POST /zones lost.org.") || !slices.Contains(calls, "DELETE /zones/example.org.") {
		t.Errorf("the calls were %q", calls)
	}
}

// TestRealPowerDNS asks a real server the same, when it is installed.
func TestRealPowerDNS(t *testing.T) {
	s := Real(t)
	talk(t, s.URL, s.Key)
	serials(t, s.URL, s.Key)
	s.Util("create-zone", "tool.org", "ns1.prov.net")
	if status, answer := ask(t, s.URL, s.Key, "GET", "/zones/tool.org.", ""); status != 200 || !strings.Contains(answer, `"soa_edit_api":""`) {
		t.Errorf("a zone made with pdnsutil: %d %s", status, answer)
	}
}

// question asks a name server over TCP.
func question(t *testing.T, w *World, at, name string, kind dnsmessage.Type) (*dnsmessage.Message, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	c, err := w.Dial(ctx, netip.AddrPortFrom(netip.MustParseAddr(at), 53))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	end, _ := ctx.Deadline()
	_ = c.SetDeadline(end)
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: kind, Class: dnsmessage.ClassINET}}}
	raw, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...)); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	raw = make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, raw); err != nil {
		return nil, err
	}
	var out dnsmessage.Message
	return &out, out.Unpack(raw)
}

func TestWorld(t *testing.T) {
	w := NewWorld(t)
	w.Serve("50.0.0.1", "org", "example.org NS ns1.example.org", "example.org NS ns.other.net", "ns1.example.org A 51.0.0.1")
	child := w.Serve("51.0.0.1", "example.org", "example.org NS ns1.example.org", "ns1.example.org A 51.0.0.1", "deep.under.example.org TXT hello", "alias.example.org CNAME www.other.net", "*.wild.example.org CNAME www.other.net")

	for _, tt := range []struct {
		at, name      string
		kind          dnsmessage.Type
		code          int
		authoritative bool
		answers       int
		authorities   int
		glue          int
	}{
		{"50.0.0.1", "example.org.", dnsmessage.TypeNS, 0, false, 0, 2, 1}, // a delegation
		{"50.0.0.1", "a.b.example.org.", dnsmessage.TypeTXT, 0, false, 0, 2, 1},
		{"50.0.0.1", "none.org.", dnsmessage.TypeNS, 3, true, 0, 1, 0},
		{"50.0.0.1", "example.com.", dnsmessage.TypeNS, 5, false, 0, 0, 0},
		{"51.0.0.1", "example.org.", dnsmessage.TypeNS, 0, true, 1, 0, 1},
		{"51.0.0.1", "EXAMPLE.org.", dnsmessage.TypeNS, 0, true, 1, 0, 1},
		{"51.0.0.1", "deep.under.example.org.", dnsmessage.TypeTXT, 0, true, 1, 0, 0},
		{"51.0.0.1", "under.example.org.", dnsmessage.TypeTXT, 0, true, 0, 1, 0},
		{"51.0.0.1", "alias.example.org.", dnsmessage.TypeTXT, 0, true, 1, 0, 0},
		{"51.0.0.1", "x.wild.example.org.", dnsmessage.TypeTXT, 0, true, 1, 0, 0},
	} {
		m, err := question(t, w, tt.at, tt.name, tt.kind)
		if err != nil {
			t.Errorf("%s at %s: %v", tt.name, tt.at, err)
			continue
		}
		if int(m.RCode) != tt.code || m.Authoritative != tt.authoritative || len(m.Answers) != tt.answers || len(m.Authorities) != tt.authorities || len(m.Additionals) != tt.glue || !m.Response || m.ID != 7 {
			t.Errorf("%s at %s: %+v", tt.name, tt.at, m)
		}
	}

	child.Lie(func(m *dnsmessage.Message) { m.Authoritative = false })
	if m, err := question(t, w, "51.0.0.1", "example.org.", dnsmessage.TypeNS); err != nil || m.Authoritative {
		t.Errorf("one that lies: %+v, %v", m, err)
	}
	child.Silence()
	if _, err := question(t, w, "51.0.0.1", "example.org.", dnsmessage.TypeNS); err == nil {
		t.Error("one that is silent answered")
	}
	if _, err := question(t, w, "52.0.0.1", "example.org.", dnsmessage.TypeNS); !errors.Is(err, ErrNobody) {
		t.Errorf("where nobody is: %v", err)
	}
	if want := "52.0.0.1:53"; !slices.Contains(w.Dialed(), want) {
		t.Errorf("dialed %q", w.Dialed())
	}

	w.Host("ns1.example.org", "51.0.0.1")
	w.Suffix("org", "a.nic.org")
	if found, err := w.LookupHost(t.Context(), "ns1.example.org"); err != nil || len(found) != 1 || found[0] != netip.MustParseAddr("51.0.0.1") {
		t.Errorf("%v, %v", found, err)
	}
	if _, err := w.LookupHost(t.Context(), "none.example.org"); err == nil {
		t.Error("a name nobody knows has an address")
	}
	if found, err := w.LookupNS(t.Context(), "org"); err != nil || !slices.Equal(found, []string{"a.nic.org"}) {
		t.Errorf("%v, %v", found, err)
	}
	if found, err := w.LookupNS(t.Context(), "com"); err == nil {
		t.Errorf("a suffix nobody knows has %v", found)
	}
}
