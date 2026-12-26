package tenantdns

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestContents(t *testing.T) {
	for _, tt := range []struct{ kind, typed, stored, shown string }{
		{"A", "50.0.0.1", "50.0.0.1", "50.0.0.1"}, {"A", " 50.0.0.1 ", "50.0.0.1", "50.0.0.1"}, {"A", "10.0.0.1", "10.0.0.1", "10.0.0.1"},
		{"A", "50.0.0.1/24", "", ""}, {"A", "2606:4700::1", "", ""}, {"A", "0.0.0.0", "", ""}, {"A", "224.0.0.1", "", ""}, {"A", "255.255.255.255", "", ""}, {"A", "www.example.org", "", ""}, {"A", "050.0.0.1", "", ""}, {"A", "", "", ""},
		{"AAAA", "2606:4700:0:0::1", "2606:4700::1", "2606:4700::1"}, {"AAAA", "50.0.0.1", "", ""}, {"AAAA", "::", "", ""}, {"AAAA", "ff02::1", "", ""}, {"AAAA", "fe80::1%eth0", "", ""}, {"AAAA", "::ffff:50.0.0.1", "", ""},
		{"CNAME", "WWW.Example.org.", "www.example.org.", "www.example.org"}, {"CNAME", "s1._domainkey.example.net", "s1._domainkey.example.net.", "s1._domainkey.example.net"}, {"CNAME", "münchen.org", "xn--mnchen-3ya.org.", "xn--mnchen-3ya.org"},
		{"CNAME", "www", "", ""}, {"CNAME", "50.0.0.1", "", ""}, {"CNAME", "_x", "", ""}, {"CNAME", "a..org", "", ""}, {"CNAME", "*.example.org", "", ""}, {"CNAME", ".", "", ""}, {"CNAME", "a.org b.org", "", ""}, {"CNAME", "_a.b_ c.org", "", ""},
		{"NS", "ns1.example.net", "ns1.example.net.", "ns1.example.net"}, {"NS", "_ns.example.net", "", ""}, {"NS", "50.0.0.1", "", ""},
		{"MX", "10 mail.example.org", "10 mail.example.org.", "10 mail.example.org"}, {"MX", "010  mail.example.org.", "10 mail.example.org.", "10 mail.example.org"}, {"MX", "0 .", "0 .", "0 ."},
		{"MX", "mail.example.org", "", ""}, {"MX", "10 50.0.0.1", "", ""}, {"MX", "70000 mail.example.org", "", ""}, {"MX", "-1 mail.example.org", "", ""}, {"MX", "10 mail", "", ""},
		{"SRV", "10 5 443 www.example.org", "10 5 443 www.example.org.", "10 5 443 www.example.org"}, {"SRV", "0 0 0 .", "0 0 0 .", "0 0 0 ."}, {"SRV", "10 443 www.example.org", "", ""}, {"SRV", "10 5 443 50.0.0.1", "", ""},
		{"CAA", `0 issue "letsencrypt.org"`, `0 issue "letsencrypt.org"`, `0 issue "letsencrypt.org"`}, {"CAA", `128 IODEF mailto:a@example.org`, `128 iodef "mailto:a@example.org"`, `128 iodef "mailto:a@example.org"`}, {"CAA", `0 issue ";"`, `0 issue ";"`, `0 issue ";"`},
		{"CAA", "1 issue a", "", ""}, {"CAA", "0 issue", "", ""}, {"CAA", `0 issue "a`, "", ""}, {"CAA", "0 is-sue a", "", ""}, {"CAA", "0 issue ä", "", ""},
		{"TXT", "v=spf1 -all", `"v=spf1 -all"`, "v=spf1 -all"}, {"TXT", `a "b" \c`, `"a \"b\" \\c"`, `a "b" \c`}, {"TXT", "ä", `"\195\164"`, "ä"}, {"TXT", "", `""`, ""}, {"TXT", `\065`, `"\\065"`, `\065`},
		{"TXT", strings.Repeat("a", 256), `"` + strings.Repeat("a", 255) + `" "a"`, strings.Repeat("a", 256)}, {"TXT", "two\nlines", "", ""}, {"TXT", "\x00", "", ""}, {"TXT", "\xff", "", ""}, {"TXT", strings.Repeat("a", 4097), "", ""},
	} {
		stored, err := kinds[tt.kind].stored(tt.typed)
		if stored != tt.stored || (err != nil) != (tt.stored == "") {
			t.Errorf("%s %q: %q, %v", tt.kind, tt.typed, stored, err)
			continue
		}
		if err != nil {
			continue
		}
		if shown, ok := kinds[tt.kind].shown(stored); !ok || shown != tt.shown {
			t.Errorf("%s %q is shown as %q, %v", tt.kind, stored, shown, ok)
		}
	}
	// What others wrote may be no text at all.
	for _, content := range []string{`"\255\254"`, `"a`, `a`, ``, `"a" b`, `"\999"`, `"\"`} {
		if shown, ok := unquote(content); ok || shown != content {
			t.Errorf("%s was read as %q", content, shown)
		}
	}
}

func TestWhole(t *testing.T) {
	for _, tt := range []struct{ typed, kind, want string }{
		{"@", "A", "example.org"}, {"www", "A", "www.example.org"}, {"A.b", "A", "a.b.example.org"}, {"*", "A", "*.example.org"}, {"*.dev", "CNAME", "*.dev.example.org"}, {"_dmarc", "TXT", "_dmarc.example.org"}, {"_sip._tcp", "SRV", "_sip._tcp.example.org"},
		{"k1._domainkey", "CNAME", "k1._domainkey.example.org"}, {"münchen", "A", "xn--mnchen-3ya.example.org"}, {"org", "A", "org.example.org"},
		{"", "A", ""}, {"www.", "A", ""}, {"www.example.org", "A", ""}, {"example.org", "A", ""}, {"www.Example.ORG", "A", ""}, {"www.example.org.", "A", ""}, {"a.*", "A", ""}, {"a*", "A", ""}, {"_dmarc", "A", ""}, {"_x", "MX", ""}, {"*", "NS", ""}, {`a\.b`, "TXT", ""}, {"a b", "TXT", ""}, {"a..b", "A", ""}, {".a", "A", ""}, {"-a", "A", ""}, {"@.a", "A", ""}, {"a/b", "A", ""},
		{strings.Repeat("a", 64), "A", ""}, {strings.Repeat("a.", 125) + "a", "A", ""},
	} {
		got, err := whole(tt.typed, "example.org", tt.kind)
		if got != tt.want || (err != nil) != (tt.want == "") {
			t.Errorf("%s %q: %q, %v", tt.kind, tt.typed, got, err)
		}
	}
	for name, want := range map[string]string{"example.org": "@", "www.example.org": "www", "a.b.example.org": "a.b"} {
		if got := relative(name, "example.org"); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// What goes in as a text comes out the same.
func FuzzText(f *testing.F) {
	for _, s := range []string{"", "a", `"`, `\`, `\"`, `\034`, "ä€😀", strings.Repeat("ä", 200), `" "`, "a;b(c)@", "\u00a0", "~\u007f"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		stored, err := storedText(s)
		if err != nil {
			if utf8.ValidString(s) && len(s) <= longestText && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r >= 0x7f && r < 0xa0 }) {
				t.Errorf("%q was refused: %v", s, err)
			}
			return
		}
		if strings.ContainsFunc(stored, func(r rune) bool { return r < ' ' || r > '~' }) {
			t.Errorf("%q is stored as %q", s, stored)
		}
		if again, ok := unquote(stored); !ok || again != s {
			t.Errorf("%q came back as %q", s, again)
		}
		// Nor does a text of somebody else crash the page.
		_, _ = unquote(s)
	})
}
