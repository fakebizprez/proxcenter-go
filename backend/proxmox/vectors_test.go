package proxmox

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// vectors.json is what the Node code did; see testdata/vectors.mts.
type vectors struct {
	Requests []struct {
		Client, Method, Path, Type, Raw, Error string
		Form                                   Form
		Text                                   *string
		JSON                                   json.RawMessage
	}
	Answers []struct {
		Client, Status, Body, Error string
		Data                        json.RawMessage
		Undefined                   bool
		Code                        int
	}
	Failures map[string]struct {
		Message, PBS string
		Class        Class
	}
	TLS []struct {
		Leaf, Mode, Host, Error string
		Class                   Class
	}
	Addresses []struct {
		URL, Host, Origin string
		Port              int
		Replaced          map[string]*string
		Endpoint          *struct {
			Host string
			Port int
		}
	}
	Encoding struct{ Text, Form, Component string }
}

func load(t *testing.T) (v vectors) {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

const token = "root@pam!t=s"

var quiet = slog.New(slog.DiscardHandler)

func newClient() *Client {
	return New(nil, quiet, Timeouts{8 * time.Second, 30 * time.Second, 15 * time.Second, 45 * time.Second})
}

// listen runs serve on each connection to a new local port.
func listen(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				serve(c)
			}()
		}
	}()
	return l.Addr().String()
}

func (c *Client) do(ctx context.Context, server string, conn Connection, r Request) (json.RawMessage, error) {
	if server == "pbs" {
		return c.PBS(ctx, conn, r)
	}
	return c.PVE(ctx, conn, r)
}

// readRequest returns a request as it came.
func readRequest(c net.Conn) string {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	var raw strings.Builder
	length := 0
	for {
		line, err := r.ReadString('\n')
		raw.WriteString(line)
		if err != nil {
			return raw.String()
		}
		if v, ok := strings.CutPrefix(strings.ToLower(line), "content-length: "); ok {
			_ = json.Unmarshal([]byte(v), &length)
		}
		if line == "\r\n" {
			break
		}
	}
	body := make([]byte, length)
	_, _ = io.ReadFull(r, body)
	return raw.String() + string(body)
}

// comparable sorts headers and lowers the case of their names. "Connection:
// keep-alive", which only Node sends, is the default of HTTP/1.1.
func comparable(raw string) (line string, headers map[string]string, body string) {
	head, body, _ := strings.Cut(raw, "\r\n\r\n")
	lines := strings.Split(head, "\r\n")
	headers = map[string]string{}
	for _, l := range lines[1:] {
		name, value, _ := strings.Cut(l, ": ")
		headers[strings.ToLower(name)] = value
	}
	delete(headers, "connection")
	return lines[0], headers, body
}

func TestRequestsMatchNode(t *testing.T) {
	got := make(chan string, 1)
	at := listen(t, func(c net.Conn) {
		got <- readRequest(c)
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\n{\"data\":1}")
	})
	c := newClient()
	for _, v := range load(t).Requests {
		r := Request{Method: v.Method, Path: v.Path, ContentType: v.Type}
		switch {
		case v.Form != nil:
			r.Body = v.Form
		case v.Text != nil:
			r.Body = *v.Text
		case v.JSON != nil:
			r.Body = struct {
				B string `json:"b"`
				A []any  `json:"a"`
			}{"<é&>", []any{1, true, nil}}
		}
		data, err := c.do(t.Context(), v.Client, Connection{BaseURL: "http://" + at, Token: token}, r)
		if climbs(v.Path) {
			// Node resolves these, and so reaches another address than meant.
			if err != errClimbs {
				t.Errorf("%q was not refused: %v", v.Path, err)
			}
			continue
		}
		if v.Client == "pbs" && v.Form != nil {
			if err == nil {
				t.Error("a form went to a Backup Server")
			}
			continue
		}
		if err != nil || string(data) != "1" {
			t.Fatalf("%s %q: %s, %v", v.Method, v.Path, data, err)
		}
		line, headers, body := comparable(strings.ReplaceAll(<-got, at, "HOST"))
		wantLine, wantHeaders, wantBody := comparable(v.Raw)
		if line != wantLine || body != wantBody || !reflect.DeepEqual(headers, wantHeaders) {
			t.Errorf("%s %q sent\n%s %v %q\nwant\n%s %v %q", v.Method, v.Path, line, headers, body, wantLine, wantHeaders, wantBody)
		}
	}
}

func TestAnswersMatchNode(t *testing.T) {
	var status, body string
	at := listen(t, func(c net.Conn) {
		readRequest(c)
		_, _ = io.WriteString(c, "HTTP/1.1 "+status+"\r\nConnection: close\r\n\r\n"+body)
	})
	c := newClient()
	for _, v := range load(t).Answers {
		raw, _ := base64.StdEncoding.DecodeString(v.Body)
		status, body = v.Status, string(raw)
		data, err := c.do(t.Context(), v.Client, Connection{BaseURL: "http://" + at, Token: token}, Request{Path: "/x"})
		if v.Error != "" {
			var e *StatusError
			if err == nil || err.Error() != v.Error {
				t.Errorf("%s %.60q: error %v, want %s", v.Client, body, err, v.Error)
			} else if v.Code != 0 && (!errors.As(err, &e) || e.Status != v.Code) {
				t.Errorf("%s %.60q: %#v has no status %d", v.Client, body, err, v.Code)
			}
			continue
		}
		var got, want any
		_ = json.Unmarshal(data, &got)
		_ = json.Unmarshal(v.Data, &want)
		if err != nil || (data == nil) != v.Undefined || !reflect.DeepEqual(got, want) {
			t.Errorf("%s %.60q: %s, %v, want %s", v.Client, body, data, err, v.Data)
		}
	}
}

func TestFailuresMatchNode(t *testing.T) {
	want := load(t).Failures
	silent := listen(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	closing := listen(t, func(c net.Conn) { _, _ = c.Read(make([]byte, 4096)) })
	reset := listen(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		_ = c.(*net.TCPConn).SetLinger(0)
	})
	short := listen(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")
	})
	gone, leave := context.WithCancel(t.Context())
	leave()
	const brief = 50 * time.Millisecond
	cases := map[string]struct {
		base    string
		ctx     context.Context
		timeout time.Duration
		token   Token
	}{
		"refused":          {base: "http://127.0.0.1:1"},
		"unknown host":     {base: "http://nowhere.invalid:1"},
		"no answer":        {base: "http://" + silent, timeout: brief},
		"caller left":      {base: "http://" + silent, ctx: gone},
		"closed":           {base: "http://" + closing},
		"closed tls":       {base: "https://" + closing},
		"reset":            {base: "http://" + reset},
		"reset tls":        {base: "https://" + reset},
		"cut short":        {base: "http://" + short},
		"no tls handshake": {base: "https://" + silent, timeout: brief},
		"not tls":          {base: "https://" + silent}, // the time to connect runs out
		"bad url":          {base: "not a url"},
		"bad scheme":       {base: "ftp://127.0.0.1"},
		"bad header":       {base: "http://" + silent, token: "a\nb"},
	}
	if len(cases) != len(want) {
		t.Errorf("%d cases, want %d", len(cases), len(want))
	}
	host := regexp.MustCompile(`127\.0\.0\.1:\d+`)
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := newClient().PVE(cmp.Or(tc.ctx, t.Context()), Connection{BaseURL: tc.base, Token: cmp.Or(tc.token, token)}, Request{Path: "/x", Timeout: tc.timeout})
			if err == nil {
				t.Fatal("no error")
			}
			if got := host.ReplaceAllString(err.Error(), "HOST"); got != want[name].Message || classOf(err) != want[name].Class {
				t.Errorf("PVE: %s (%s), want %s (%s)", got, classOf(err), want[name].Message, want[name].Class)
			}
		})
		t.Run(name+" PBS", func(t *testing.T) {
			t.Parallel()
			_, err := newClient().PBS(cmp.Or(tc.ctx, t.Context()), Connection{BaseURL: tc.base, Token: cmp.Or(tc.token, token)}, Request{Path: "/x", Timeout: tc.timeout})
			if err == nil || host.ReplaceAllString(err.Error(), "HOST") != want[name].PBS {
				t.Errorf("PBS: %v, want %s", err, want[name].PBS)
			}
		})
	}
}

func TestAddressesMatchNode(t *testing.T) {
	v := load(t)
	for _, v := range v.Addresses {
		a, err := parseAddress(v.URL)
		if a.host != v.Host {
			t.Errorf("host of %q is %q (%v), want %q", v.URL, a.host, err, v.Host)
		}
		if got := Origin(v.URL); got != v.Origin {
			t.Errorf("origin of %q is %q, want %q", v.URL, got, v.Origin)
		}
		for host, want := range v.Replaced {
			got, err := replaceHost(v.URL, host)
			if want != nil { // a fragment is never sent, so Go drops it
				*want, _, _ = strings.Cut(*want, "#")
			}
			if want == nil && err == nil || want != nil && got != *want {
				t.Errorf("%q moved to %q is %q (%v), want %v", v.URL, host, got, err, want)
			}
		}
	}
	if got := Escape(v.Encoding.Text); got != v.Encoding.Component {
		t.Errorf("component %s, want %s", got, v.Encoding.Component)
	}
	if got := (Form{{"k", v.Encoding.Text}}).Encode(); got != v.Encoding.Form {
		t.Errorf("form %s, want %s", got, v.Encoding.Form)
	}
}

func FuzzParseAddress(f *testing.F) {
	for _, s := range []string{"https://[::1", "https://@:", "https://h/..", "https://0x.1", "https://%", "https://[]:1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a, err := parseAddress(s)
		_ = Origin(s)
		_ = Hostname(s)
		_, _ = replaceHost(s, s)
		if err == nil {
			if again, err := parseAddress(a.String()); err != nil || again != a {
				t.Errorf("%q gives %+v, then %+v (%v)", s, a, again, err)
			}
		}
	})
}

// The certificates have the same shapes as those Node was tried with.
func TestCertificatesMatchNode(t *testing.T) {
	ca := issue(t, certOptions{cn: "ca", ca: true})
	other := issue(t, certOptions{cn: "ca", ca: true})
	old := issue(t, certOptions{cn: "old", ca: true, expired: true})
	sub := issue(t, certOptions{cn: "sub", ca: true, by: ca})
	local := []string{"127.0.0.1", "localhost"}
	leaves := map[string]*testCert{
		"node":                 issue(t, certOptions{cn: "pve1", by: ca, names: local}),
		"other name":           issue(t, certOptions{cn: "localhost", by: ca, names: []string{"10.9.9.9", "pve9"}}),
		"name only in CN":      issue(t, certOptions{cn: "localhost", by: ca}),
		"only an address":      issue(t, certOptions{cn: "localhost", by: ca, names: []string{"10.9.9.9"}}),
		"expired":              issue(t, certOptions{cn: "pve1", by: ca, names: local, expired: true}),
		"client only":          issue(t, certOptions{cn: "pve1", by: ca, names: local, client: true}),
		"by the old authority": issue(t, certOptions{cn: "pve1", by: old, names: local}),
		"by a lower authority": issue(t, certOptions{cn: "pve1", by: sub, names: local}),
		"self-signed":          issue(t, certOptions{cn: "pbs", names: []string{"pbs"}}),
		"self-signed expired":  issue(t, certOptions{cn: "pbs", names: []string{"pbs"}, expired: true}),
	}
	anchor := func(kind string, c *testCert, checkName bool) *Trust {
		return &Trust{Kind: kind, PEM: toPEM(c.cert), Fingerprint: fingerprint(c.cert), CheckName: checkName}
	}
	advice := regexp.MustCompile(`; if the root CA is installed locally.*$`)
	prints := regexp.MustCompile(`([0-9A-F]{2}:){31}[0-9A-F]{2}`)
	servers := map[string]*tlsServer{}
	for name, leaf := range leaves {
		servers[name] = serveTLS(t, leaf, nil)
	}
	c := newClient()
	for _, v := range load(t).TLS {
		leaf := leaves[v.Leaf]
		wrong := anchor(Certificate, leaf, true)
		wrong.Fingerprint = "AA:BB"
		conn := Connection{Token: token, BaseURL: "https://" + net.JoinHostPort(v.Host, servers[v.Leaf].port)}
		switch v.Mode {
		case "system":
		case "insecure":
			conn.InsecureTLS, conn.Trust = true, anchor(ClusterCA, other, true)
		case "authority":
			conn.Trust = anchor(ClusterCA, ca, true)
		case "authority without name":
			conn.Trust = anchor(ClusterCA, ca, false)
		case "other authority":
			conn.Trust = anchor(ClusterCA, other, false)
		case "old authority":
			conn.Trust = anchor(ClusterCA, old, false)
		case "lower authority":
			conn.Trust = anchor(ClusterCA, sub, false)
		case "leaf as authority":
			conn.Trust = anchor(ClusterCA, leaf, false)
		case "pinned":
			conn.Trust = anchor(Certificate, leaf, true)
		case "pinned, other fingerprint":
			conn.Trust = wrong
		case "pinned to the node":
			conn.Trust = anchor(Certificate, leaves["node"], true)
		case "pinned to the authority":
			conn.Trust = anchor(Certificate, ca, true)
		case "unreadable anchor":
			conn.Trust = &Trust{Kind: ClusterCA, PEM: "garbage", Fingerprint: "AA", CheckName: true}
		default:
			t.Fatalf("unknown mode %q", v.Mode)
		}
		before := servers[v.Leaf].seen()
		_, err := c.PVE(t.Context(), conn, Request{Path: "/x"})
		got := ""
		if err != nil {
			got = prints.ReplaceAllString(err.Error(), "FP")
			if classOf(err) != v.Class {
				t.Errorf("%s, %s: class %s, want %s", v.Leaf, v.Mode, classOf(err), v.Class)
			}
			if len(servers[v.Leaf].seen()) != len(before) {
				t.Errorf("%s, %s: the token was sent to a refused server", v.Leaf, v.Mode)
			}
		}
		if want := advice.ReplaceAllString(v.Error, ""); (got == "") != (want == "") {
			t.Errorf("%s, %s, %s: %q, but Node gives %q", v.Leaf, v.Mode, v.Host, got, want)
		} else if got != want && !(v.Leaf == "client only" && v.Mode == "leaf as authority") { // Go finds the other fault first
			t.Errorf("message for %s, %s, %s: %q, want %q", v.Leaf, v.Mode, v.Host, got, want)
		}
	}
	// A console uses the same rules.
	dialer := func(conn Connection) error {
		s, err := tls.Dial("tcp", "127.0.0.1:"+servers["node"].port, conn.TLSConfig("127.0.0.1"))
		if err == nil {
			_ = s.Close()
		}
		return err
	}
	if err := dialer(Connection{Trust: anchor(ClusterCA, ca, true)}); err != nil {
		t.Error(err)
	}
	for _, conn := range []Connection{{}, {Trust: anchor(ClusterCA, other, false)}} {
		if dialer(conn) == nil {
			t.Error("a console accepted the wrong certificate")
		}
	}
}

func TestTokenHidesItself(t *testing.T) {
	conn := Connection{ID: "c1", Token: "root@pam!t=verysecret"}
	var b bytes.Buffer
	slog.New(slog.NewJSONHandler(&b, nil)).Info("x", "conn", conn, "token", conn.Token)
	slog.New(slog.NewTextHandler(&b, nil)).Info("x", "conn", conn, "token", conn.Token)
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		b.WriteString(sprintf(f, conn))
	}
	if strings.Contains(b.String(), "verysecret") {
		t.Errorf("the token shows: %s", b.String())
	}
}
