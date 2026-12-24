package syslog

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/settings/schema"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
	"github.com/fakebizprez/proxcenter-go/harness/vectors"
)

func TestNodeVectors(t *testing.T) {
	var cases []struct {
		Kind   string
		Input  json.RawMessage
		Output any
	}
	vectors.Load(t, &cases)
	parsed := func(form schema.Type) func(json.RawMessage) any {
		return func(raw json.RawMessage) any {
			var in any
			_ = json.Unmarshal(raw, &in)
			v, issues := form.Parse(in)
			if len(issues) > 0 {
				return map[string]any{"issues": issues}
			}
			return map[string]any{"value": v}
		}
	}
	checks := map[string]func(json.RawMessage) any{
		"destination": parsed(storedForm), "syslog": parsed(configForm),
		"hostname": func(raw json.RawMessage) any {
			var in struct {
				Machine string
				URLs    map[string]string
			}
			_ = json.Unmarshal(raw, &in)
			return defaultHost(in.Machine, func(name string) string { return in.URLs[name] })
		},
		"format": func(raw json.RawMessage) any {
			var in struct {
				Event struct {
					ID, TenantID, Action, Category, Status                                                                    string
					Timestamp                                                                                                 time.Time
					UserID, UserEmail, APITokenID, ResourceType, ResourceID, ResourceName, IPAddress, UserAgent, ErrorMessage *string
					Details                                                                                                   json.RawMessage
				}
				Format, Hostname string
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				t.Fatal(err)
			}
			e, about := in.Event, string(in.Event.Details)
			row := audit.Row{ID: e.ID, Tenant: e.TenantID, UserID: e.UserID, Email: e.UserEmail, TokenID: e.APITokenID, Action: e.Action, Category: e.Category, Status: e.Status, Error: e.ErrorMessage,
				ResourceType: e.ResourceType, ResourceID: e.ResourceID, ResourceName: e.ResourceName, IP: e.IPAddress, UserAgent: e.UserAgent, Details: &about}
			row.Time.Time = e.Timestamp
			return format(row, destination{Facility: 13, Format: in.Format}, source{in.Hostname, 42, "1.6.0"})
		},
	}
	for _, c := range cases {
		raw, err := json.Marshal(checks[c.Kind](c.Input))
		var got any
		if err == nil {
			err = json.Unmarshal(raw, &got)
		}
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, c.Output) {
			t.Errorf("%s of %.700s\ngot  %.900v\nwant %.900v", c.Kind, c.Input, got, c.Output)
		}
	}
}

func listen(t *testing.T) (net.Listener, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, l.Addr().(*net.TCPAddr).Port
}

// lines returns what arrives at a listener, line by line.
func lines(l net.Listener) <-chan string {
	out := make(chan string, 100)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				in := bufio.NewScanner(conn)
				for in.Scan() {
					out <- in.Text()
				}
			}()
		}
	}()
	return out
}

func expect(t *testing.T, from <-chan string, want string) {
	t.Helper()
	select {
	case got := <-from:
		if !strings.Contains(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%q did not arrive", want)
	}
}

func fast(t *testing.T) {
	first := firstRetry
	firstRetry = 20 * time.Millisecond
	t.Cleanup(func() { firstRetry = first })
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("never: %s", what)
}

func TestSenderConnectsAgain(t *testing.T) {
	fast(t)
	l, port := listen(t)
	_ = l.Close() // nobody listens yet
	s := newSender(t.Context(), destination{Host: "127.0.0.1", Port: port, Transport: "tcp"})
	s.send("one")
	s.send("two")
	eventually(t, "a failure is counted", func() bool { return s.status().Failed > 0 })
	if got := s.status(); got.Connected || got.LastError == nil || got.LastFail == nil || got.Sent != 0 {
		t.Errorf("%+v", got)
	}
	l, err := net.Listen("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	in := bufio.NewReader(conn)
	for _, want := range []string{"one\n", "two\n"} {
		if got, err := in.ReadString('\n'); got != want || err != nil {
			t.Fatalf("%q, %v", got, err)
		}
	}
	eventually(t, "both are counted", func() bool { got := s.status(); return got.Sent == 2 && got.Connected })

	// The collector restarts: the next line must not go into the old connection.
	_ = conn.Close()
	eventually(t, "the end is noticed", func() bool { return !s.status().Connected })
	s.send("three")
	expect(t, lines(l), "three")
	s.cancel()
	eventually(t, "it stops", func() bool { return !s.status().Connected })
}

func TestSenderDropsTheOldest(t *testing.T) {
	s := &sender{wake: make(chan struct{}, 1)}
	for i := range maxQueue + 5 {
		s.send(strings.Repeat("x", i))
	}
	line, _ := s.next()
	if s.status().Dropped != 5 || len(line) != 5 {
		t.Errorf("%d dropped, the next has %d", s.status().Dropped, len(line))
	}
}

func TestSenderStopsWhileBlocked(t *testing.T) {
	l, port := listen(t)
	s := newSender(t.Context(), destination{Host: "127.0.0.1", Port: port, Transport: "tcp"})
	for range 100 {
		s.send(strings.Repeat("x", 1<<20)) // nobody reads
	}
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	eventually(t, "it connects", func() bool { return s.status().Connected })
	time.Sleep(100 * time.Millisecond)
	s.cancel()
	eventually(t, "it stops", func() bool { return !s.status().Connected })
}

func TestFrame(t *testing.T) {
	for _, tt := range []struct{ transport, framing, line, want string }{
		{"tcp", "newline", "é", "é\n"}, {"tls", "octet-counting", "é", "2 é"}, {"udp", "octet-counting", "é", "é"}, {"udp", "", strings.Repeat("x", 9000), strings.Repeat("x", 8192)},
	} {
		if got := string(frame(destination{Transport: tt.transport, Framing: tt.framing}, tt.line)); got != tt.want {
			t.Errorf("%s %s: %.20q", tt.transport, tt.framing, got)
		}
	}
}

func TestSendOnce(t *testing.T) {
	l, port := listen(t)
	got := lines(l)
	if err := sendOnce(t.Context(), destination{Host: "127.0.0.1", Port: port, Transport: "tcp"}, "over tcp"); err != nil {
		t.Error(err)
	}
	expect(t, got, "over tcp")

	packets, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packets.Close()
	if err := sendOnce(t.Context(), destination{Host: "127.0.0.1", Port: packets.LocalAddr().(*net.UDPAddr).Port, Transport: "udp"}, "over udp"); err != nil {
		t.Error(err)
	}
	buf := make([]byte, 100)
	if n, _, err := packets.ReadFrom(buf); err != nil || string(buf[:n]) != "over udp" {
		t.Errorf("%q, %v", buf[:n], err)
	}

	_ = l.Close()
	if err := sendOnce(t.Context(), destination{Host: "127.0.0.1", Port: port, Transport: "tcp"}, "x"); err == nil {
		t.Error("sent to nobody")
	}
}

func TestTLS(t *testing.T) {
	// The certificate of httptest is for 127.0.0.1 and example.com.
	web := httptest.NewTLSServer(nil)
	defer web.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: web.Certificate().Raw}))
	plain, port := listen(t)
	got := lines(tls.NewListener(plain, &tls.Config{Certificates: web.TLS.Certificates}))
	for name, tt := range map[string]struct {
		tls tlsSettings
		ok  bool
	}{
		"known CA":         {tlsSettings{Verify: true, CA: ca}, true},
		"another name":     {tlsSettings{Verify: true, CA: ca, ServerName: "example.com"}, true},
		"wrong name":       {tlsSettings{Verify: true, CA: ca, ServerName: "other.test"}, false},
		"unknown CA":       {tlsSettings{Verify: true}, false},
		"damaged CA":       {tlsSettings{Verify: true, CA: "x"}, false},
		"check turned off": {tlsSettings{ServerName: "other.test"}, true},
	} {
		err := sendOnce(t.Context(), destination{Host: "127.0.0.1", Port: port, Transport: "tls", TLS: tt.tls}, name)
		if (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil {
			expect(t, got, name)
		}
	}
}

func TestForwarder(t *testing.T) {
	fast(t)
	db := pgtest.New(t)
	l, port := listen(t)
	got := lines(l)
	save := func(list ...destination) {
		t.Helper()
		if err := settings.Set(t.Context(), db, settingKey, "default", config{1, list}); err != nil {
			t.Fatal(err)
		}
	}
	base := destination{ID: "a", Name: "a", Enabled: true, Host: "127.0.0.1", Port: port, Transport: "tcp", Format: "rfc5424", Framing: "newline", Facility: 13, Categories: []string{}}
	off, picky := base, base
	off.ID, off.Enabled = "off", false
	picky.ID, picky.Categories, picky.Hostname = "picky", []string{"vms"}, "own-name"
	save(base, off, picky)

	f := newForwarder(db, slog.New(slog.DiscardHandler), source{"node-1", 1, "1"})
	log := audit.New(db, slog.New(slog.DiscardHandler))
	log.Forward = f.forward
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); f.run(ctx) }()

	record := func(action, category string) {
		t.Helper()
		if _, err := log.Record(t.Context(), audit.Entry{Action: action, Category: category, Details: map[string]any{"password": "hunter2", "n": 1}}); err != nil {
			t.Fatal(err)
		}
	}
	record("login", "auth")
	select {
	case line := <-got:
		if !strings.Contains(line, " node-1 proxcenter 1 login ") || strings.Contains(line, "hunter2") || !strings.Contains(line, `\"password\":\"[redacted\]\"`) {
			t.Error(line)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("nothing arrived")
	}
	record("start", "vms")
	both := <-got + <-got
	if !strings.Contains(both, "own-name") || !strings.Contains(both, "node-1") {
		t.Error(both)
	}
	f.mu.Lock()
	if len(f.senders) != 2 {
		t.Errorf("%d connections", len(f.senders))
	}
	old := f.senders["a"]
	renamed := base
	renamed.Name, renamed.Format = "b", "cef"
	if f.sender(renamed) != old {
		t.Error("a new format closed the connection")
	}
	renamed.TLS.Verify = true
	if f.sender(renamed) == old {
		t.Error("new TLS settings kept the connection")
	}
	f.mu.Unlock()

	// Damaged settings and a lost database stop nothing but the sending.
	if err := settings.Set(t.Context(), db, settingKey, "default", "nonsense"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.loaded = time.Time{}
	f.mu.Unlock()
	record("stop", "vms")
	db.Close()
	f.mu.Lock()
	f.loaded = time.Time{}
	f.mu.Unlock()
	f.forward(audit.Row{Action: "x"})
	eventually(t, "the rows are taken", func() bool { return len(f.rows) == 0 })
	stop()
	<-done
	select {
	case line := <-got:
		t.Errorf("sent %q", line)
	default:
	}
}

func TestForwardNeverWaits(t *testing.T) {
	f := newForwarder(nil, slog.New(slog.DiscardHandler), source{})
	f.mu.Lock() // as while settings are saved
	defer f.mu.Unlock()
	for range maxQueue + 3 {
		f.forward(audit.Row{})
	}
	if f.lost.Load() != 3 {
		t.Errorf("%d lost", f.lost.Load())
	}
}
