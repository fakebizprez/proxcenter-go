package tenantdns

import (
	"strings"
	"testing"
)

func TestReadName(t *testing.T) {
	for in, want := range map[string]string{
		"Example.ORG": "example.org", " example.org. ": "example.org", "münchen.example": "xn--mnchen-3ya.example", "example。org": "example.org", "a-b.example.org": "a-b.example.org",
		"xn--mnchen-3ya.example": "xn--mnchen-3ya.example", strings.Repeat("a", 63) + ".org": strings.Repeat("a", 63) + ".org",
		"": "", ".": "", "org": "", "example..org": "", ".example.org": "", "example.org..": "", "exa mple.org": "", "_dmarc.example.org": "", "-a.org": "", "a-.org": "", "*.example.org": "", "50.0.0.1": "", "::1": "", `a\.b.org`: "", "a/b.org": "",
		"example.org\x00": "", "https://example.org": "", "a@example.org": "", strings.Repeat("a", 64) + ".org": "", strings.Repeat("a.", 127) + "org": "", "xn--a.org": "", "\u202eexample.org": "",
	} {
		if got, err := ascii(in); got != want || (err != nil) != (want == "") {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
}
