package balancers

import (
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "write the stored examples anew")

const (
	one   = "11111111-2222-3333-4444-555555555501"
	two   = "11111111-2222-3333-4444-555555555502"
	three = "11111111-2222-3333-4444-555555555503"
)

func ip(s string) netip.Addr     { return netip.MustParseAddr(s) }
func net4(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func everybody() []netip.Prefix { return []netip.Prefix{net4("0.0.0.0/0")} }

func setupOf(size string, all ...listener) setup {
	return setup{Public: ip("203.0.113.20"), Network: net4("10.0.0.0/24"), Size: size, Listeners: all,
		Certificates: map[string]string{one: strings.Repeat("a1", 32), two: strings.Repeat("b2", 32)}}
}

func tcpListener() listener {
	return listener{ID: one, Port: 5432, Protocol: "tcp", Sources: []netip.Prefix{net4("198.51.100.0/24"), net4("192.0.2.7/32")}, Limit: 200, IdleSeconds: 3600, Method: "source", ProxyProtocol: true,
		Check: check{Type: "tcp", Every: 5, Fall: 3, Rise: 2}, Next: 8,
		Targets: []target{{ID: 3, Address: ip("10.0.0.11"), Port: 5432, Weight: 1}, {ID: 7, Address: ip("10.0.0.12"), Port: 5433, Weight: 10}}}
}

func passListener() listener {
	return listener{ID: two, Port: 443, Protocol: "passthrough", Sources: everybody(), IdleSeconds: 60, Method: "leastconn",
		Check: check{Type: "http", Path: "/health?full=1", Host: "www.example.test", Every: 2, Fall: 1, Rise: 1}, Next: 2,
		Targets: []target{{ID: 1, Address: ip("10.0.0.11"), Port: 8443, Weight: 1}}}
}

func httpListener() listener {
	return listener{ID: one, Port: 80, Protocol: "http", Sources: everybody(), IdleSeconds: 60, Method: "roundrobin",
		Check: check{Type: "http", Path: "/", Every: 60, Fall: 10, Rise: 10}, Next: 2, Targets: []target{{ID: 1, Address: ip("10.0.0.11"), Port: 8080, Weight: 100}}}
}

func httpsListener() listener {
	l := httpListener()
	l.ID, l.Port, l.Protocol, l.Certificates = three, 443, "https", []string{one, two}
	return l
}

// examples has one configuration of every kind that the program writes.
func examples() map[string]setup {
	redirect := httpListener()
	redirect.Redirect, redirect.Targets = true, nil
	silent := passListener()
	silent.Port, silent.Check = 8443, check{Type: "tcp", Every: 5, Fall: 3, Rise: 2}
	nobody := tcpListener()
	nobody.ID, nobody.Port, nobody.Targets = three, 25, nil
	return map[string]setup{
		"tcp":         setupOf("small", tcpListener()),
		"passthrough": setupOf("medium", passListener()),
		"tls-check":   setupOf("medium", silent),
		"http":        setupOf("small", httpListener()),
		"https":       setupOf("large", httpsListener(), redirect),
		"no-targets":  setupOf("small", nobody),
		"empty":       setupOf("small"),
	}
}

func placeOf() place {
	return place{Own: ip("10.0.0.5"), Peer: ip("10.0.0.6"), Inside: "ens18", Outside: "ens19", Public: net4("203.0.113.20/24"), Gateway: ip("203.0.113.1")}
}

func TestConfig(t *testing.T) {
	stored := func(name, text string) {
		t.Helper()
		file := filepath.Join("testdata", name)
		if *update {
			if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if text != string(want) {
			t.Errorf("%s is not as stored:\n%s", name, text)
		}
	}
	for name, s := range examples() {
		text, sum, err := s.haproxy()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if again, _, _ := s.haproxy(); again != text {
			t.Errorf("%s is another one the second time", name)
		}
		line := "    description pxc-" + sum + "\n"
		if !strings.Contains(text, line) || sumOf(strings.Replace(text, line, "", 1)) != sum {
			t.Errorf("%s does not tell its own SHA-256", name)
		}
		stored(name+".cfg", text)
	}
	text, err := placeOf().keepalived()
	if err != nil {
		t.Fatal(err)
	}
	stored("keepalived.conf", text)
}

// What comes from the database goes through the same types again.
func TestConfigRefuses(t *testing.T) {
	for name, change := range map[string]func(*setup){
		"no public address":        func(s *setup) { s.Public = netip.Addr{} },
		"IPv6":                     func(s *setup) { s.Public = ip("2001:db8::1") },
		"a size nobody knows":      func(s *setup) { s.Size = "huge" },
		"a port that is none":      func(s *setup) { s.Listeners[0].Port = 70000 },
		"a protocol":               func(s *setup) { s.Listeners[0].Protocol = "udp" },
		"a method":                 func(s *setup) { s.Listeners[0].Method = "random" },
		"an identifier":            func(s *setup) { s.Listeners[0].ID = "x y" },
		"a target outside":         func(s *setup) { s.Listeners[0].Targets[0].Address = ip("10.0.1.11") },
		"a target without a place": func(s *setup) { s.Listeners[0].Targets[0].Address = netip.Addr{} },
		"a target without number":  func(s *setup) { s.Listeners[0].Targets[0].ID = 0 },
		"the same number twice":    func(s *setup) { s.Listeners[0].Targets[1].ID = 3 },
		"a certificate":            func(s *setup) { s.Listeners[0] = httpsListener(); delete(s.Certificates, two) },
		"a file name":              func(s *setup) { s.Listeners[0] = httpsListener(); s.Certificates[two] = "../../etc/shadow" },
		"nobody may come in":       func(s *setup) { s.Listeners[0].Sources = nil },
		"two on one port":          func(s *setup) { s.Listeners = append(s.Listeners, tcpListener()); s.Listeners[1].ID = two },
		"two with one identifier":  func(s *setup) { s.Listeners = append(s.Listeners, tcpListener()); s.Listeners[1].Port = 81 },
	} {
		s := setupOf("small", tcpListener())
		change(&s)
		if text, sum, err := s.haproxy(); err == nil || text != "" || sum != "" {
			t.Errorf("%s is written:\n%s", name, text)
		}
	}
	for name, change := range map[string]func(*place){
		"no peer":         func(p *place) { p.Peer = netip.Addr{} },
		"itself as peer":  func(p *place) { p.Peer = p.Own },
		"a card":          func(p *place) { p.Outside = "ens19 }" },
		"one card":        func(p *place) { p.Outside = p.Inside },
		"no card":         func(p *place) { p.Inside = "" },
		"another gateway": func(p *place) { p.Gateway = ip("198.51.100.1") },
	} {
		p := placeOf()
		change(&p)
		if text, err := p.keepalived(); err == nil || text != "" {
			t.Errorf("%s is written:\n%s", name, text)
		}
	}
}

// Only a constant may become text of a line. Go sees to that, except for a conversion.
func TestOnlyConstants(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, name := range files {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, isCall := n.(*ast.CallExpr)
			if !isCall || len(call.Args) != 1 {
				return true
			}
			if to, named := call.Fun.(*ast.Ident); named && to.Name == "fixed" {
				if _, constant := call.Args[0].(*ast.BasicLit); !constant {
					t.Errorf("%s makes a line of something that is not a constant", name)
				}
				found++
			}
			return true
		})
	}
	if found == 0 {
		t.Error("no conversion was found, so this test looks for the wrong thing")
	}
}

// shape is the first word of each line and how many follow. Neither program sees
// more of a line than its words, as long as none of them has a quote, a comment, a
// variable or an end of its own.
func shape(t *testing.T, text string) (out []string) {
	t.Helper()
	if !regexp.MustCompile(`^[\n A-Za-z0-9%(),./:;=?&_{}+@~*\[\]"-]*$`).MatchString(text) {
		t.Fatalf("a character that means something else:\n%q", text)
	}
	before := ""
	for line := range strings.SplitSeq(text, "\n") {
		words := strings.Fields(line)
		if strings.HasSuffix(before, "track_interface {") && len(words) == 1 {
			words[0] = "." // the name of a card stands alone here
		}
		before = line
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		if len(words) > 1 && slices.Contains([]string{"option", "timeout", "stats", "http-request", "http-check", "acl"}, words[0]) {
			words[0] += " " + words[1]
		}
		out = append(out, words[0]+strings.Repeat(" .", len(words)-1))
	}
	return out
}

// Whatever stands in a text field, it is refused or it is one word at its place.
func FuzzConfig(f *testing.F) {
	for _, s := range []string{"", "/", "/health", "www.example.test", "ens19", one, strings.Repeat("a1", 32), "a b", "a\nserver x 127.0.0.1:22", "a\r", `"`, "'", "#", `\`, "$HOME", "${HOME}", "%[src]", "a;b", "{", "}", "a0", "0", "\x00", "é", "a\u2028b", "roundrobin", "http"} {
		f.Add(s, s, s, s, s)
	}
	f.Fuzz(func(t *testing.T, a, b, c, d, e string) {
		s := setupOf("small", passListener(), httpsListener())
		s.Listeners[1].Port = 8443
		plain := s
		plain.Listeners = slices.Clone(s.Listeners)
		plain.Certificates = maps.Clone(s.Certificates)
		s.Listeners[0].Check.Path, s.Listeners[0].Check.Host = a, b
		s.Listeners[0].Method = c
		if c != "leastconn" {
			plain.Listeners[0].Method = "roundrobin"
		}
		if c == "source" { // it has a line more
			plain.Listeners[0].Method = c
		}
		s.Listeners[0].ID = d
		s.Certificates[two] = e
		if b == "" {
			plain.Listeners[0].Check.Host = ""
		}
		if text, _, err := s.haproxy(); err == nil {
			want, _, err := plain.haproxy()
			if err != nil {
				t.Fatal(err)
			}
			if got, want := shape(t, text), shape(t, want); !slices.Equal(got, want) {
				t.Errorf("%q %q %q %q %q:\n%s", a, b, c, d, e, text)
			}
		}
		p := placeOf()
		p.Inside, p.Outside = d, e
		if text, err := p.keepalived(); err == nil {
			want, err := placeOf().keepalived()
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(shape(t, text), shape(t, want)) {
				t.Errorf("%q %q:\n%s", d, e, text)
			}
		}
	})
}
