package harness

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSigninMask(t *testing.T) {
	mask := func(text string) string {
		v, err := decode([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return encode(testMasker().value(v, true))
	}
	token := func(subject string, minutes int) string {
		at := time.Now().Add(time.Duration(minutes) * time.Minute).Unix()
		part := base64.RawURLEncoding.EncodeToString
		return part([]byte(`{"alg":"RS256"}`)) + "." + part(fmt.Appendf(nil, `{"sub":%q,"exp":%d}`, subject, at)) + ".c2ln"
	}
	a, b := strings.Repeat("A", 32), strings.Repeat("B", 32)
	for name, tt := range map[string]struct {
		left, right string
		same        bool
	}{
		"secrets":                        {a, b, true},
		"a secret in an address":         {"otpauth://x?secret=" + a + "&i=1", "otpauth://x?secret=" + b + "&i=1", true},
		"a short secret":                 {a, b[:31], false},
		"recovery codes":                 {"ABCDE-FGH23", "ZZZZZ-99999", true},
		"a recovery code and a bad one":  {"ABCDE-FGH23", "ABCDE-FGH01", false},
		"states":                         {"/a?state=" + strings.Repeat("x", 43), "/a?state=" + strings.Repeat("y", 43), true},
		"a state that says something":    {"/a?state=" + strings.Repeat("x", 43), "/a?state=abc", false},
		"grants":                         {"oidc_abcdefghij_1", "oidc_ABCDEFGHIJ-2", true},
		"grants of another kind":         {"oidc_abcdefghij_1", "ldap_abcdefghij_1", false},
		"a reason that looks like one":   {"oidc_sub_mismatch", "oidc_sub_mismatcx", false},
		"tokens for one user":            {token("ann", 5), token("ann", 5), true},
		"tokens for two users":           {token("ann", 5), token("bob", 5), false},
		"tokens that end at other times": {token("ann", 5), token("ann", 50), false},
	} {
		if l, r := mask(encode(tt.left)), mask(encode(tt.right)); (l == r) != tt.same {
			t.Errorf("%s: %s and %s", name, l, r)
		}
	}
	// The same value twice is not two values.
	if l, r := mask(encode(list{a, a})), mask(encode(list{a, b})); l == r {
		t.Error("two secrets look like one")
	}
}
