package harness

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// coProxmox stands in for the consoles of a Proxmox server. It writes down all
// it sees, in one list for each console.
type coProxmox struct {
	*httptest.Server
	spice net.Listener

	mu   sync.Mutex
	seen []string
	// play is what the server does with the next console.
	play  func(ctx context.Context, p *coProxmox, c *websocket.Conn)
	ended chan struct{}

	authority, other coCertificate // of the cluster, and one nobody trusts
	leaf             atomic.Pointer[tls.Certificate]
	config           *tls.Config
	reject           bool
}

type coCertificate struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func coAuthority(t testing.TB, name string) coCertificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	model := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte(name)}
	raw, err := x509.CreateCertificate(rand.Reader, model, model, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(raw)
	return coCertificate{cert, key}
}

func (a coCertificate) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw}))
}

func (a coCertificate) issue(t testing.TB, name string) *tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}, a.cert, key.Public(), a.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}
}

func coServer(t testing.TB) *coProxmox {
	p := &coProxmox{ended: make(chan struct{}, 8), authority: coAuthority(t, "Proxmox Virtual Environment"), other: coAuthority(t, "Someone")}
	p.leaf.Store(p.authority.issue(t, "pve1.lab.test"))
	p.Server = httptest.NewUnstartedServer(p)
	p.config = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{*p.leaf.Load()}}, nil
	}}
	p.TLS = p.config.Clone()
	p.Config.ErrorLog = nil
	p.StartTLS()
	t.Cleanup(p.Close)
	var err error
	if p.spice, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.spice.Close() })
	go func() {
		for {
			c, err := p.spice.Accept()
			if err != nil {
				return
			}
			go p.viewer(c)
		}
	}()
	return p
}

func (p *coProxmox) note(format string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seen = append(p.seen, "Proxmox: "+fmt.Sprintf(format, args...))
}

// wait returns when Proxmox sees the end of a console.
func (p *coProxmox) wait(say func(string, ...any)) {
	select {
	case <-p.ended:
	case <-time.After(5 * time.Second):
		say("Proxmox never saw the end")
	}
}

const coSecret = "PVEVNC:6BCD1234::c2Vj+cmV0/="

func (p *coProxmox) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if path := r.URL.EscapedPath(); strings.HasSuffix(path, "/vncwebsocket") {
		self := "https://" + r.Host
		p.note("a WebSocket on %s port=%s ticket=%v origin=%s token=%v protocol=%q", path, r.URL.Query().Get("port"), r.URL.Query().Get("vncticket") == coSecret,
			strings.Replace(r.Header.Get("Origin"), self, "<pve>", 1), r.Header.Get("Authorization") == "PVEAPIToken="+PVEToken, r.Header.Get("Sec-WebSocket-Protocol"))
		defer func() { p.ended <- struct{}{} }()
		if p.reject {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true, Subprotocols: []string{"binary"}})
		if err != nil {
			return
		}
		c.SetReadLimit(1 << 24)
		p.play(r.Context(), p, c)
		return
	}
	w.Header().Set("Connection", "close")
	var data any
	switch path := r.URL.Path; {
	case strings.HasSuffix(path, "/vncproxy"), strings.HasSuffix(path, "/termproxy"):
		data = obj{"port": "5900", "ticket": coSecret, "user": "root@pam!harness", "upid": coTask("vncproxy", "100")}
	case strings.HasSuffix(path, "/spiceproxy"):
		_, port, _ := net.SplitHostPort(p.spice.Addr().String())
		data = coSpiceConfig(obj{"proxy": "http://pve1.lab.test:" + port, "ca": strings.ReplaceAll(p.authority.pem(), "\n", `\n`)})
	case strings.HasSuffix(path, "/cluster/resources"):
		data = list{obj{"id": "qemu/100", "type": "qemu", "vmid": 100, "node": "pve1", "status": "running", "pool": "apps"}}
	default:
		data = list{}
	}
	_ = json.NewEncoder(w).Encode(obj{"data": data})
}

// viewer answers one SPICE channel: a CONNECT, TLS, and an echo of what comes.
func (p *coProxmox) viewer(c net.Conn) {
	defer func() { _ = c.Close(); p.ended <- struct{}{} }()
	r := bufio.NewReader(c) // not http, because a ticket is no host name
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			p.note("a viewer that says nothing")
			return
		}
		if line == "\r\n" {
			break
		}
		p.note("%q", line)
	}
	if p.reject {
		_, _ = io.WriteString(c, "HTTP/1.1 401 invalid ticket\r\n\r\n")
		return
	}
	_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
	secured := tls.Server(c, p.config)
	if secured.Handshake() != nil {
		p.note("no TLS")
		return
	}
	buf := make([]byte, 4)
	for {
		if _, err := io.ReadFull(secured, buf); err != nil {
			p.note("the channel ended")
			return
		}
		p.note("channel got %q", buf)
		_, _ = secured.Write([]byte(strings.ToUpper(string(buf))))
	}
}

// A line of a dialog, from either end.
func (p *coProxmox) hear(ctx context.Context, c *websocket.Conn) error {
	kind, data, err := c.Read(ctx)
	if err != nil {
		p.note("the end, with %v", coClose(err))
		return err
	}
	if len(data) > 100 {
		data = fmt.Appendf(nil, "%d bytes", len(data))
	}
	p.note("got %s %q", kind, data)
	return nil
}

func coClose(err error) string {
	var with websocket.CloseError
	if as := websocket.CloseStatus(err); as != -1 {
		with, _ = asClose(err)
		return fmt.Sprintf("%d %q", with.Code, with.Reason)
	}
	return "no close message"
}

func asClose(err error) (websocket.CloseError, bool) {
	for err != nil {
		if c, ok := err.(websocket.CloseError); ok {
			return c, true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			break
		}
		err = u.Unwrap()
	}
	return websocket.CloseError{}, false
}

// coSide is one copy of ProxCenter with its stand-in.
type coSide struct {
	*Side
	pve *coProxmox
}

func coStart(t testing.TB, lab *Lab, name string, front Front) *coSide {
	s := &coSide{lab.Start(t, name, front), coServer(t)}
	steps := tnStage("acme", "elsewhere", "other", "acme-else")
	Observe(t, s.Side, steps)
	s.variables["pve2"] = s.pve.URL
	s.variables["pem"] = s.pve.authority.pem()
	tnSQL(slices.Concat(tnAcmeVDC, []string{
		`UPDATE "Connection" SET "baseUrl" = '{{pve2}}'`,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", tls_trust_kind, tls_trust_pem, tls_trust_fingerprint, "apiTokenEnc", "updatedAt") SELECT 'c-tls', 'trusted', type, "baseUrl", false, 'cluster_ca', '{{pem}}', 'confirmed', "apiTokenEnc", now() FROM "Connection" WHERE id = '{{conn}}' RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`UPDATE rbac_user_roles SET scope_type = 'global', scope_target = NULL WHERE id IN ('g2', 'g4')`,
	})...)(t, s.Side)
	return s
}

// open asks for a console and returns the path of its WebSocket.
func (s *coSide) open(t testing.TB, as, conn, what string) string {
	path := "/api/v1/connections/" + conn + "/guests/qemu/pve1/100/" + what
	if what == "shell" {
		path = "/api/v1/connections/" + conn + "/nodes/pve1/terminal"
	}
	req, _ := http.NewRequest("POST", s.URL+s.fill(path), nil)
	req.Header.Set("Origin", s.URL)
	res, err := s.client(as).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var answer struct {
		Data struct {
			ID string `json:"sessionId"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &answer); answer.Data.ID == "" {
		t.Fatalf("%s: no console: %d %s", s.Name, res.StatusCode, raw)
	}
	return "/api/internal/ws/" + what + "/" + answer.Data.ID
}

func (s *coSide) dial(t testing.TB, as, path string, header http.Header) (*websocket.Conn, int) {
	if header == nil {
		header = http.Header{"Origin": {s.URL}}
	}
	c, res, err := websocket.Dial(t.Context(), s.URL+path, &websocket.DialOptions{HTTPClient: &http.Client{Jar: s.client(as).Jar}, HTTPHeader: header, Subprotocols: []string{"binary"}})
	if err != nil {
		if res == nil {
			t.Fatal(err)
		}
		return nil, res.StatusCode
	}
	c.SetReadLimit(1 << 24)
	return c, res.StatusCode
}

// coScript is one dialog, with the parts of both ends.
type coScript struct {
	name    string
	play    func(ctx context.Context, p *coProxmox, c *websocket.Conn)
	browser func(t testing.TB, s *coSide, say func(string, ...any))
}

func coRead(ctx context.Context, c *websocket.Conn, say func(string, ...any)) bool {
	ctx, cancel := context.WithTimeout(ctx, 80*time.Second)
	defer cancel()
	kind, data, err := c.Read(ctx)
	if err != nil {
		say("the end, with %s", coClose(err))
		return false
	}
	if len(data) > 100 {
		data = fmt.Appendf(nil, "%d bytes", len(data))
	}
	say("got %s %q", kind, data)
	return true
}

// coTalk opens a console, says something, and listens until the end.
func coTalk(what, conn string, lines ...string) func(testing.TB, *coSide, func(string, ...any)) {
	return func(t testing.TB, s *coSide, say func(string, ...any)) {
		c, _ := s.dial(t, "admin", s.open(t, "admin", conn, what), nil)
		say("protocol %q", c.Subprotocol())
		for _, line := range lines {
			if !coRead(t.Context(), c, say) {
				return
			}
			kind := websocket.MessageBinary
			if rest, ok := strings.CutPrefix(line, "text:"); ok {
				kind, line = websocket.MessageText, rest
			}
			if err := c.Write(t.Context(), kind, []byte(line)); err != nil {
				say("cannot write")
			}
		}
		for coRead(t.Context(), c, say) {
		}
	}
}

func coSay(c *websocket.Conn, kind websocket.MessageType, text string) {
	_ = c.Write(context.Background(), kind, []byte(text))
}

// coLogIn plays the start of a shell.
func coLogIn(then func(ctx context.Context, p *coProxmox, c *websocket.Conn)) func(ctx context.Context, p *coProxmox, c *websocket.Conn) {
	return func(ctx context.Context, p *coProxmox, c *websocket.Conn) {
		if p.hear(ctx, c) != nil {
			return
		}
		coSay(c, websocket.MessageBinary, "OK")
		time.Sleep(50 * time.Millisecond) // or Node may meet two messages at once
		then(ctx, p, c)
	}
}

func coIdle(ctx context.Context, p *coProxmox, c *websocket.Conn) {
	coSay(c, websocket.MessageBinary, "hello")
	for p.hear(ctx, c) == nil {
	}
}

func coScripts() []coScript {
	const text, binary = websocket.MessageText, websocket.MessageBinary
	refuse := func(yes bool, then func(testing.TB, *coSide, func(string, ...any))) func(testing.TB, *coSide, func(string, ...any)) {
		return func(t testing.TB, s *coSide, say func(string, ...any)) {
			s.pve.reject = yes
			defer func() { s.pve.reject = false }()
			then(t, s, say)
		}
	}
	return []coScript{
		{name: "a screen", play: func(ctx context.Context, p *coProxmox, c *websocket.Conn) {
			coSay(c, binary, "RFB 003.008\n")
			_ = p.hear(ctx, c)
			coSay(c, text, "sent as text")
			_ = p.hear(ctx, c)
			coSay(c, binary, strings.Repeat("x", 3<<20)) // a whole screen
			_ = p.hear(ctx, c)
			_ = c.Close(websocket.StatusNormalClosure, "bye")
		}, browser: coTalk("console", "{{conn}}", "RFB 003.008\n", "text:typed as text", "last")},
		{name: "a screen that breaks off", play: func(ctx context.Context, p *coProxmox, c *websocket.Conn) {
			coSay(c, binary, "x")
			time.Sleep(50 * time.Millisecond)
			_ = c.CloseNow()
		}, browser: coTalk("console", "{{conn}}")},
		{name: "a screen the browser closes", play: coIdle, browser: func(t testing.TB, s *coSide, say func(string, ...any)) {
			c, _ := s.dial(t, "admin", s.open(t, "admin", "{{conn}}", "console"), nil)
			coRead(t.Context(), c, say)
			_ = c.Close(websocket.StatusNormalClosure, "done")
			s.pve.wait(say)
			s.pve.ended <- struct{}{}
		}},
		{name: "a screen Proxmox refuses", browser: refuse(true, coTalk("console", "{{conn}}"))},
		{name: "a screen with a confirmed certificate", play: coIdle, browser: func(t testing.TB, s *coSide, say func(string, ...any)) {
			c, _ := s.dial(t, "admin", s.open(t, "admin", "c-tls", "console"), nil)
			coRead(t.Context(), c, say)
			_ = c.Close(websocket.StatusNormalClosure, "")
		}},
		{name: "a screen whose certificate has changed", browser: func(t testing.TB, s *coSide, say func(string, ...any)) {
			path := s.open(t, "admin", "c-tls", "console")
			old := s.pve.leaf.Swap(s.pve.other.issue(t, "pve1.lab.test"))
			defer s.pve.leaf.Store(old)
			c, _ := s.dial(t, "admin", path, nil)
			coRead(t.Context(), c, say)
			s.pve.ended <- struct{}{}
		}},
		{name: "a frame that is too large", play: coIdle, browser: func(t testing.TB, s *coSide, say func(string, ...any)) {
			c, _ := s.dial(t, "admin", s.open(t, "admin", "{{conn}}", "console"), nil)
			coRead(t.Context(), c, say)
			_ = c.Write(t.Context(), binary, make([]byte, 1<<20))
			_ = c.Write(t.Context(), binary, make([]byte, 1<<20+1))
			_, _, err := c.Read(t.Context())
			say("closed with %d", websocket.CloseStatus(err))
		}},
		{name: "a shell", play: coLogIn(func(ctx context.Context, p *coProxmox, c *websocket.Conn) {
			coSay(c, binary, "root@pve1:~# ")
			_ = p.hear(ctx, c)
			coSay(c, text, "as text")
			_ = p.hear(ctx, c)
			_ = c.Close(websocket.StatusNormalClosure, "logout")
		}), browser: coTalk("shell", "{{conn}}", "0:2:ls", "text:1:80:24:")},
		{name: "a shell that closes with a code of its own", play: coLogIn(func(_ context.Context, _ *coProxmox, c *websocket.Conn) { _ = c.Close(4321, "own") }), browser: coTalk("shell", "{{conn}}")},
		{name: "a shell that fails", play: coLogIn(func(_ context.Context, _ *coProxmox, c *websocket.Conn) {
			_ = c.Close(websocket.StatusInternalError, "failed")
		}), browser: coTalk("shell", "{{conn}}")},
		{name: "a shell that breaks off", play: coLogIn(func(_ context.Context, _ *coProxmox, c *websocket.Conn) { _ = c.CloseNow() }), browser: coTalk("shell", "{{conn}}")},
		{name: "a shell that refuses the ticket", play: func(ctx context.Context, p *coProxmox, c *websocket.Conn) {
			_ = p.hear(ctx, c)
			coSay(c, text, "permission denied")
			_ = p.hear(ctx, c)
		}, browser: coTalk("shell", "{{conn}}")},
		{name: "a session used twice", play: coIdle, browser: func(t testing.TB, s *coSide, say func(string, ...any)) {
			path := s.open(t, "admin", "{{conn}}", "console")
			first, _ := s.dial(t, "admin", path, nil)
			coRead(t.Context(), first, say)
			second, _ := s.dial(t, "admin", path, nil)
			coRead(t.Context(), second, say)
			_ = first.Close(websocket.StatusNormalClosure, "")
		}},
		{name: "a session nobody asked for", browser: func(t testing.TB, s *coSide, say func(string, ...any)) {
			c, _ := s.dial(t, "admin", "/ws/shell/11111111-2222-3333-4444-555555555555", nil)
			coRead(t.Context(), c, say)
			s.pve.ended <- struct{}{}
		}},
		{name: "a page of another site", browser: func(t testing.TB, s *coSide, say func(string, ...any)) {
			path := s.open(t, "admin", "{{conn}}", "console")
			for _, h := range []http.Header{{"Origin": {"https://evil.example"}}, {"Origin": {s.URL}, "Sec-Fetch-Site": {"same-site"}}, {"Origin": {"null"}}} {
				_, status := s.dial(t, "admin", path, h)
				say("answered with %d", status)
			}
			s.pve.ended <- struct{}{}
		}},
		{name: "a machine by SPICE", browser: func(t testing.TB, s *coSide, say func(string, ...any)) {
			path := s.open(t, "admin", "{{conn}}", "spice")
			for range 2 { // one WebSocket for each channel
				c, _ := s.dial(t, "admin", path, nil)
				_ = c.Write(t.Context(), binary, []byte("link"))
				coRead(t.Context(), c, say)
				_ = c.Close(websocket.StatusNormalClosure, "")
				s.pve.wait(say)
			}
			s.pve.ended <- struct{}{}
		}},
		{name: "a machine by SPICE with a certificate", browser: func(t testing.TB, s *coSide, say func(string, ...any)) {
			c, _ := s.dial(t, "admin", s.open(t, "admin", "c-tls", "spice"), nil)
			_ = c.Write(t.Context(), binary, []byte("link"))
			coRead(t.Context(), c, say)
			_ = c.Close(websocket.StatusNormalClosure, "")
		}},
		{name: "SPICE with the certificate of another node", browser: coOtherLeaf(func(p *coProxmox, t testing.TB) *tls.Certificate { return p.authority.issue(t, "pve2.lab.test") })},
		{name: "SPICE with a certificate nobody vouches for", browser: coOtherLeaf(func(p *coProxmox, t testing.TB) *tls.Certificate { return p.other.issue(t, "pve1.lab.test") })},
		{name: "SPICE that refuses the ticket", browser: refuse(true, coTalk("spice", "{{conn}}"))},
		{name: "rights that end", play: coIdle, browser: func(t testing.TB, s *coSide, say func(string, ...any)) {
			// All at once, because Node looks once a minute.
			said := make([][]string, 5)
			var all sync.WaitGroup
			for i, one := range []struct{ as, what string }{{"admin", "console"}, {"elsewhere", "console"}, {"acme", "console"}, {"acme-else", "console"}, {"elsewhere", "spice"}} {
				c, _ := s.dial(t, one.as, s.open(t, one.as, "{{conn}}", one.what), nil)
				all.Go(func() {
					for coRead(t.Context(), c, func(f string, args ...any) { said[i] = append(said[i], fmt.Sprintf(f, args...)) }) {
					}
				})
			}
			time.Sleep(time.Second)
			tnSQL(`UPDATE sessions SET revoked_at = now() AT TIME ZONE 'UTC' WHERE user_id = '{{admin id}}'`,
				`DELETE FROM rbac_user_roles WHERE id = 'g2'`, `UPDATE vdcs SET pve_pool_name = 'elsewhere' WHERE id = 'v-acme'`, `UPDATE users SET enabled = false WHERE id = 'acme-else'`)(t, s.Side)
			all.Wait()
			for i, lines := range said {
				say("%d: %s", i, strings.Join(lines, ", then "))
			}
			for range 4 {
				s.pve.wait(say)
			}
			time.Sleep(300 * time.Millisecond) // the rows come after
			rows, err := s.DB.Query(t.Context(), `SELECT concat_ws(' ', action, category, resource_type, resource_id, status, tenant_id, user_email, details::jsonb - 'durationSeconds' - 'connectionId') FROM audit_logs WHERE action = 'console.close' ORDER BY 1`)
			if err != nil {
				t.Fatal(err)
			}
			var row string
			for rows.Next() {
				_ = rows.Scan(&row)
				say("row: %s", row)
			}
		}},
	}
}

// coOtherLeaf opens SPICE on a machine that shows another certificate than its
// node.
func coOtherLeaf(leaf func(*coProxmox, testing.TB) *tls.Certificate) func(testing.TB, *coSide, func(string, ...any)) {
	return func(t testing.TB, s *coSide, say func(string, ...any)) {
		path := s.open(t, "admin", "c-tls", "spice")
		old := s.pve.leaf.Swap(leaf(s.pve, t))
		defer s.pve.leaf.Store(old)
		c, _ := s.dial(t, "admin", path, nil)
		coRead(t.Context(), c, say)
	}
}

// run plays a dialog and returns what both ends saw.
func (s *coSide) run(t testing.TB, script coScript) []string {
	s.pve.mu.Lock()
	s.pve.play, s.pve.seen = script.play, nil
	s.pve.mu.Unlock()
	var lines []string
	script.browser(t, s, func(format string, args ...any) { lines = append(lines, "Browser: "+fmt.Sprintf(format, args...)) })
	s.pve.wait(func(line string, _ ...any) { lines = append(lines, line) })
	s.pve.mu.Lock()
	defer s.pve.mu.Unlock()
	slices.Sort(s.pve.seen) // several consoles can be open at once
	return append(lines, s.pve.seen...)
}

func TestConsoles(t *testing.T) {
	t.Parallel()
	lab := NewLab(t)
	sides := map[string]*coSide{}
	var mu sync.Mutex
	t.Run("start", func(t2 *testing.T) {
		for name, front := range map[string]Front{"node": nil, "go": goServer} {
			t2.Run(name, func(t2 *testing.T) {
				t2.Parallel()
				l := lab
				if front == nil {
					l = lab.Original()
				}
				s := coStart(t, l, name, front)
				mu.Lock()
				sides[name] = s
				mu.Unlock()
			})
		}
	})
	if t.Failed() {
		return
	}
	for _, script := range coScripts() {
		t.Run(script.name, func(t *testing.T) {
			var node, port []string
			var both sync.WaitGroup
			both.Go(func() { node = sides["node"].run(t, script) })
			both.Go(func() { port = sides["go"].run(t, script) })
			both.Wait()
			if !slices.Equal(node, port) {
				t.Errorf("Node:\n  %s\nGo:\n  %s", strings.Join(node, "\n  "), strings.Join(port, "\n  "))
			}
			if testing.Verbose() {
				t.Log("\n  " + strings.Join(port, "\n  "))
			}
		})
	}
}
