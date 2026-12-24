package dns

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/harness/vectors"
)

type nodeCall struct {
	Method, URL string
	Body        any
	Headers     map[string]string
}

// script plays the answers of a server and writes down what was sent.
type script struct {
	replies [][2]any
	seen    []nodeCall
}

func (s *script) RoundTrip(r *http.Request) (*http.Response, error) {
	c := nodeCall{Method: r.Method, URL: r.URL.String(), Headers: map[string]string{}}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&c.Body)
	}
	for name := range r.Header {
		c.Headers[strings.ToLower(name)] = r.Header.Get(name)
	}
	s.seen = append(s.seen, c)
	reply := s.replies[0]
	s.replies = s.replies[1:]
	return &http.Response{StatusCode: int(reply[0].(float64)), Body: io.NopCloser(strings.NewReader(reply[1].(string))), Request: r}, nil
}

func text(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestNodeVectors(t *testing.T) {
	var node struct {
		Messages []struct {
			Zone, Name, Value string
			Add               bool
			Hex               any
		}
		Question string
		Signed   []struct{ Algorithm, Message, MAC string }
		Servers  []struct {
			In  string
			Out struct {
				Host  string
				Port  int
				Error string
			}
		}
		Names []struct {
			In, Record string
			Zones      []string
		}
		Opens []struct {
			ID          string
			Credentials map[string]string
			Error       string
		}
		Calls []struct {
			ID, What    string
			Credentials map[string]string
			Replies     [][2]any
			Seen        []nodeCall
			Error       string
		}
	}
	vectors.Load(t, &node)
	for _, m := range node.Messages {
		got, err := change(0x1234, m.Zone, m.Name, m.Value, m.Add)
		if want, ok := m.Hex.(string); ok && (err != nil || hex.EncodeToString(got) != want) || !ok && err == nil {
			t.Errorf("%.40s %v: %x, %v, want %v", m.Name, m.Add, got, err, m.Hex)
		}
	}
	if q, _ := question(0xfffe, "lab.test"); hex.EncodeToString(q) != node.Question {
		t.Errorf("question: %x", q)
	}
	for _, s := range node.Signed {
		q, _ := question(7, "lab.test")
		signed, mac, err := tsigKey{"key.lab.test", s.Algorithm, []byte("secret")}.sign(q, time.Unix(1790000000, 0))
		if err != nil || hex.EncodeToString(signed) != s.Message || hex.EncodeToString(mac) != s.MAC {
			t.Errorf("%s: %x %x %v", s.Algorithm, signed, mac, err)
		}
	}
	for _, s := range node.Servers {
		host, port, err := splitServer(s.In)
		if (err != nil) != (s.Out.Error != "") || err == nil && (host != s.Out.Host || port != json.Number(itoa(s.Out.Port)).String()) {
			t.Errorf("%q: %q %q %v, want %+v", s.In, host, port, err, s.Out)
		}
	}
	for _, n := range node.Names {
		if name := recordName(n.In); name != n.Record || !reflect.DeepEqual(candidates(name), n.Zones) {
			t.Errorf("%s: %s %v", n.In, name, candidates(name))
		}
	}
	for _, o := range node.Opens {
		if _, err := Open(o.ID, o.Credentials, nil); (err != nil) != (o.Error != "") || err != nil && err.Error() != o.Error {
			t.Errorf("%s %v: %v, want %q", o.ID, o.Credentials, err, o.Error)
		}
	}
	for i, c := range node.Calls {
		s := &script{replies: c.Replies}
		z, err := Open(c.ID, c.Credentials, &http.Client{Transport: s})
		if err != nil {
			t.Fatal(err)
		}
		switch c.What {
		case "add":
			err = z.server.add(t.Context(), "_acme-challenge.lab.test", "value")
		case "remove":
			err = z.Remove(t.Context(), "*.lab.test", "value")
		default:
			err = z.Check(t.Context(), "lab.test")
		}
		if text(err) != c.Error {
			t.Errorf("%d %s %s: %q, want %q", i, c.ID, c.What, text(err), c.Error)
		}
		if len(s.seen) != len(c.Seen) {
			t.Errorf("%d %s %s: %+v, want %+v", i, c.ID, c.What, s.seen, c.Seen)
			continue
		}
		for j := range c.Seen {
			if !reflect.DeepEqual(s.seen[j], c.Seen[j]) {
				t.Errorf("%d %s %s: %+v, want %+v", i, c.ID, c.What, s.seen[j], c.Seen[j])
			}
		}
	}
}

func itoa(n int) string { raw, _ := json.Marshal(n); return string(raw) }

// standIn is a name server with one zone, lab.test, over UDP and TCP.
type standIn struct {
	key      tsigKey
	udp      net.PacketConn
	tcp      net.Listener
	mu       sync.Mutex
	texts    map[string]bool // name and value
	code     int
	tsig     int // error to answer
	truncate bool
	unsigned bool
	forge    bool
	quiet    bool // on UDP
	seen     []string
}

func newStandIn(t *testing.T) *standIn {
	s := &standIn{key: tsigKey{"key", "hmac-sha256", []byte("secret")}, texts: map[string]bool{}}
	var err error
	if s.tcp, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	if s.udp, err = net.ListenPacket("udp", s.tcp.Addr().String()); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = s.tcp.Close(); _ = s.udp.Close() })
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, from, err := s.udp.ReadFrom(buf)
			if err != nil {
				return
			}
			if answer := s.answer(t, "udp", bytes.Clone(buf[:n])); answer != nil {
				_, _ = s.udp.WriteTo(append([]byte("??"), answer[2:]...), from) // of someone else
				_, _ = s.udp.WriteTo(answer, from)
			}
		}
	}()
	go func() {
		for {
			c, err := s.tcp.Accept()
			if err != nil {
				return
			}
			size := make([]byte, 2)
			if _, err := io.ReadFull(c, size); err == nil {
				m := make([]byte, be.Uint16(size))
				_, _ = io.ReadFull(c, m)
				answer := s.answer(t, "tcp", m)
				_, _ = c.Write(append(u16(nil, len(answer)), answer...))
			}
			_ = c.Close()
		}
	}()
	return s
}

func (s *standIn) answer(t *testing.T, network string, raw []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if network == "udp" && s.quiet {
		return nil
	}
	m, err := read(raw)
	if err != nil {
		t.Errorf("the server cannot read %x", raw)
		return nil
	}
	name, next, _ := readName(raw, 12)
	question := raw[12 : next+4]
	kind := "query"
	if m.flags&(0xf<<11) == opUpdate {
		kind = "update"
	}
	sig, _ := m.signature()
	s.seen = append(s.seen, network+" "+kind+" "+name)
	flags := flagAnswer | flagAuthoritative | m.flags&(0xf<<11) | s.code
	var records []byte
	count := 0
	if kind == "query" && name == "lab.test" && s.code == 0 {
		records = append(u16(u16([]byte{0xc0, 12}, typeSOA), classIN), 0, 0, 0, 60, 0, 1, 0)
		count = 1
	} else if kind == "query" && s.code == 0 {
		flags |= 3
	}
	if network == "udp" && s.truncate {
		return append(header(int(be.Uint16(raw)), flags|flagTruncated, 1, 0, 0, 0), question...)
	}
	out := append(append(header(int(be.Uint16(raw)), flags, 1, count, 0, 0), question...), records...)
	if sig == nil {
		return out
	}
	body := bytes.Clone(raw[:sig.start])
	be.PutUint16(body[10:], be.Uint16(body[10:])-1)
	if !bytes.Equal(s.key.mac(body, *sig, nil), sig.mac) {
		t.Error("a wrong signature")
	}
	if kind == "update" && s.code == 0 {
		// After the zone comes one record, with its name.
		at, afterName, _ := readName(raw, next+4)
		class, size := int(be.Uint16(raw[afterName+2:])), int(be.Uint16(raw[afterName+8:]))
		value := at + " " + string(raw[afterName+11:afterName+10+size])
		if s.texts[value] = class == classIN; class == classNONE {
			delete(s.texts, value)
		}
	}
	if s.unsigned {
		return out
	}
	back := signature{signed: sig.signed, fudge: 300, err: s.tsig}
	back.mac = s.key.mac(out, back, sig.mac)
	if s.forge {
		back.mac[0]++
	}
	data, _ := appendName(nil, s.key.algorithm)
	data = append(u16(u16(u48(data, back.signed), back.fudge), len(back.mac)), back.mac...)
	data = u16(u16(append(data, raw[:2]...), back.err), 0)
	out, _ = appendName(out, s.key.name)
	out = append(u16(u16(out, typeTSIG), classANY), 0, 0, 0, 0)
	out = append(u16(out, len(data)), data...)
	be.PutUint16(out[10:], 1)
	return out
}

func (s *standIn) has(text string) bool { s.mu.Lock(); defer s.mu.Unlock(); return s.texts[text] }

func (s *standIn) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := s.seen
	s.seen = nil
	return seen
}

func TestUpdates(t *testing.T) {
	s := newStandIn(t)
	open := func(change ...string) *Zone {
		c := map[string]string{"server": s.tcp.Addr().String(), "keyName": "Key.", "keyAlgorithm": "hmac-sha256", "keySecret": "c2VjcmV0"}
		for i := 0; i < len(change); i += 2 {
			c[change[i]] = change[i+1]
		}
		z, err := Open("rfc2136", c, nil)
		if err != nil {
			t.Fatal(err)
		}
		z.server.(*updater).udp = 200 * time.Millisecond
		return z
	}
	const name = "_acme-challenge.pc.lab.test"
	add := func(z *Zone) error { return z.server.add(t.Context(), name, "value") }
	if err := add(open()); err != nil || !s.has(name+" value") {
		t.Fatalf("%v, %v", err, s.texts)
	}
	if err := open().Check(t.Context(), "pc.lab.test"); err != nil {
		t.Error(err)
	}
	if err := open().Remove(t.Context(), "pc.lab.test", "value"); err != nil || s.has(name+" value") {
		t.Errorf("the value stays: %v", err)
	}
	s.take()
	if err := add(open("zone", "lab.test.")); err != nil {
		t.Errorf("a zone from the form: %v", err)
	}
	if seen := s.take(); len(seen) != 1 {
		t.Errorf("a zone from the form: %v", seen)
	}
	for problem, set := range map[string]func(){
		"":              func() { s.truncate = true },
		" ":             func() { s.truncate, s.quiet = false, true },
		"BADKEY":        func() { s.quiet, s.code, s.tsig = false, 9, 17 },
		"NOTAUTH":       func() { s.tsig = 0 },
		"update-policy": func() { s.code = 5 },
	} {
		s.mu.Lock()
		s.truncate, s.quiet, s.code, s.tsig = false, false, 0, 0
		if set(); problem == "NOTAUTH" {
			s.code = 9
		}
		s.mu.Unlock()
		err := add(open("zone", "lab.test"))
		if strings.TrimSpace(problem) == "" && err != nil || problem != "" && problem != " " && !strings.Contains(text(err), problem) {
			t.Errorf("%q: %v", problem, err)
		}
	}
	s.mu.Lock()
	s.code, s.tsig, s.truncate, s.quiet, s.unsigned = 0, 0, false, false, true
	s.mu.Unlock()
	if err := add(open()); !strings.Contains(text(err), "without signing") {
		t.Errorf("an answer without a signature: %v", err)
	}
	s.mu.Lock()
	s.unsigned, s.forge = false, true
	s.mu.Unlock()
	if err := add(open()); !strings.Contains(text(err), "does not verify") {
		t.Errorf("a forged answer: %v", err)
	}
	if err := open().Check(t.Context(), "other.test"); !strings.Contains(text(err), "serves no zone above _acme-challenge.other.test") {
		t.Error(err)
	}
	if err := open("zone", "lab.test").Check(t.Context(), "evil-lab.test"); err == nil {
		t.Error("a name outside the zone")
	}
}

// Whatever a server sends, reading it must end.
func FuzzRead(f *testing.F) {
	q, _ := question(1, "lab.test")
	signed, _, _ := tsigKey{"k", "hmac-sha256", []byte("s")}.sign(q, time.Now())
	f.Add(signed)
	f.Add(append(header(1, flagAnswer, 1, 0, 0, 0), 0xc0, 12))
	f.Fuzz(func(_ *testing.T, raw []byte) {
		if m, err := read(raw); err == nil {
			_, _ = m.signature()
		}
	})
}

// fakeInternet answers the resolver of Go with a few records.
type fakeInternet struct {
	records map[string][]string // "server TYPE name"
	down    bool
	looks   int
	after   func(looks int)
}

func (f *fakeInternet) dial(_ context.Context, _, address string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(address)
	if !strings.HasPrefix(host, "192.0.2.") {
		host = "system"
	} else if f.down {
		return nil, errors.New("no way out")
	}
	here, there := net.Pipe()
	go func() {
		defer there.Close()
		size := make([]byte, 2)
		if _, err := io.ReadFull(there, size); err != nil {
			return
		}
		raw := make([]byte, be.Uint16(size))
		if _, err := io.ReadFull(there, raw); err != nil {
			return
		}
		name, next, _ := readName(raw, 12)
		kind := map[int]string{1: "A", 2: "NS", 5: "CNAME", 16: "TXT", 28: "AAAA"}[int(be.Uint16(raw[next:]))]
		if kind == "TXT" {
			f.looks++
			f.after(f.looks)
		}
		values := f.records[host+" "+kind+" "+name]
		body := raw[12 : next+4]
		n := 0
		for _, v := range values {
			var data []byte
			switch kind {
			case "A":
				data = net.ParseIP(v).To4()
			case "TXT":
				data = append([]byte{byte(len(v))}, v...)
			default:
				data, _ = appendName(nil, v)
			}
			body = append(u16(u16(append(body, 0xc0, 12), int(be.Uint16(raw[next:]))), classIN), 0, 0, 0, 0)
			body = append(u16(body, len(data)), data...)
			n++
		}
		flags := flagAnswer | flagAuthoritative | 0x180
		if n == 0 {
			flags |= 3
		}
		out := append(header(int(be.Uint16(raw)), flags, 1, n, 0, 0), body...)
		_, _ = there.Write(append(u16(nil, len(out)), out...))
	}()
	return here, nil
}

func TestWait(t *testing.T) {
	const name, alias = "_acme-challenge.lab.test", "abc.auth.test"
	f := &fakeInternet{after: func(int) {}, records: map[string][]string{
		"system CNAME " + name: {alias}, "system NS auth.test": {"ns1.auth.test", "ns2.auth.test", "gone.auth.test"},
		"system A ns1.auth.test": {"192.0.2.1"}, "system A ns2.auth.test": {"192.0.2.2"},
		"192.0.2.1 TXT " + alias: {"other", "value"},
	}}
	r := Resolver{Dial: f.dial, Every: time.Millisecond, Longest: 30 * time.Millisecond}
	if _, err := r.wait(t.Context(), name, "value"); !strings.Contains(text(err), alias) || !strings.Contains(text(err), "ns2.auth.test") || strings.Contains(text(err), "ns1") {
		t.Errorf("one server lags: %v", err)
	}
	r.Longest = time.Minute
	f.looks, f.after = 0, func(n int) {
		if n == 6 {
			f.records["192.0.2.2 TXT "+alias] = []string{"value"}
		}
	}
	if ok, err := r.wait(t.Context(), name, "value"); !ok || err != nil || f.looks < 6 {
		t.Errorf("after a while: %v, %v, %d looks", ok, err, f.looks)
	}
	f.down = true
	if ok, err := r.wait(t.Context(), name, "value"); ok || err != nil {
		t.Errorf("a firewall: %v, %v", ok, err)
	}
	if ok, err := r.wait(t.Context(), "_acme-challenge.nowhere.test", "value"); ok || err != nil {
		t.Errorf("no zone: %v, %v", ok, err)
	}
}
