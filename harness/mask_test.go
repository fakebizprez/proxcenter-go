package harness

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/secret"
)

func testMasker() *masker {
	return &masker{replace: strings.NewReplacer("http://a", "<self>"), numbers: map[string]string{"4022": "<port>"}, ids: map[string]string{}, started: time.Now(),
		keys: func() (*secret.Keyring, error) { return nil, errors.New("none") }, exact: true}
}

func TestMask(t *testing.T) {
	mask := func(text string) string {
		v, err := decode([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return encode(testMasker().value(v, true))
	}
	const a, b = `"cmy1galek0001qg2o7dpnzzoc"`, `"cmy1galej0001rn2o3k4zvr24"`
	for name, tt := range map[string]struct {
		left, right string
		same        bool
	}{
		"ids differ":                {a, b, true},
		"ids used the same way":     {`[` + a + `,` + a + `]`, `[` + b + `,` + b + `]`, true},
		"id that points elsewhere":  {`[` + a + `,` + a + `]`, `[` + a + `,` + b + `]`, false},
		"id inside a path":          {`"/c/cmy1galek0001qg2o7dpnzzoc/x"`, `"/c/cmy1galej0001rn2o3k4zvr24/x"`, true},
		"nanoid inside a path":      {`["Ab3dEf-hIj_lAb3dEf-hI","/u/Ab3dEf-hIj_lAb3dEf-hI/x"]`, `["zz3dEf-hIj_lAb3dEf-hI","/u/zz3dEf-hIj_lAb3dEf-hI/x"]`, true},
		"another nanoid in a path":  {`["Ab3dEf-hIj_lAb3dEf-hI","/u/Ab3dEf-hIj_lAb3dEf-hI/x"]`, `["zz3dEf-hIj_lAb3dEf-hI","/u/Ab3dEf-hIj_lAb3dEf-hI/x"]`, false},
		"id against no id":          {a, `null`, false},
		"times":                     {`"2026-12-24T10:55:24.173Z"`, `"2026-12-24T10:55:25.001Z"`, true},
		"time without decimals":     {`"2026-12-24T10:55:24.173Z"`, `"2026-12-24T10:55:24Z"`, false},
		"time in another zone form": {`"2026-12-24T10:55:24.173Z"`, `"2026-12-24T10:55:24.173+00:00"`, false},
		"time against text":         {`"2026-12-24T10:55:24.173Z"`, `"yesterday"`, false},
		"ordinary words":            {`"start"`, `"stop"`, false},
		"numbers":                   {`1`, `1.0`, false},
		"number against text":       {`1`, `"1"`, false},
		"null against empty":        {`null`, `""`, false},
		"field name like a nanoid":  {`{"warmZeroRateLimitMBps":1}`, `{"warmZeroRateLimitMbps":1}`, false},
		"id as a key":               {`{` + a + `:1}`, `{` + b + `:1}`, true},
		"role ids":                  {`"role_Ab3dEf-hIj_l"`, `"role_zz3dEf-hIj_x"`, true},
		"kinds of ids":              {`"role_Ab3dEf-hIj_l"`, `"assign_Ab3dEf-hIj_l"`, false},
		"spread roles":              {`"tenant_role_acme_mia_ab_1Xy"`, `"tenant_role_acme_mia_zz-1Xy"`, true},
		"spread roles of others":    {`"tenant_role_acme_mia_ab_1Xy"`, `"tenant_role_acme_tom_zz-1Xy"`, false},
		"built-in roles":            {`"role_tenant_admin"`, `"role_k8s_operator"`, false},
		"built-in role against id":  {`"role_k8s_operator"`, `"role_Ab3dEf-hIj_l"`, false},
		"network name of an id":     {`["6f1c1a52-3a0e-4d5b-9a51-0b8f6d1c2e3f","vba36ef1"]`, `["0a7e8c11-94c2-4f0e-8b3d-7c5f2a9e1d40","v7597e6d"]`, true},
		"network name of no id":     {`"v1234567"`, `"v1234568"`, false},
		"key order":                 {`{"a":1,"b":2}`, `{"b":2,"a":1}`, true},
	} {
		if l, r := mask(tt.left), mask(tt.right); (l == r) != tt.same {
			t.Errorf("%s: %s and %s", name, l, r)
		}
	}
}

func TestMaskOpensPrefixedKeys(t *testing.T) {
	keys, err := secret.NewKeyring("unit-secret", map[string][]byte{}, "")
	if err != nil {
		t.Fatal(err)
	}
	seal := func(plain string) string {
		s, err := keys.Encrypt(plain)
		if err != nil {
			t.Fatal(err)
		}
		return "enc:" + s
	}
	m := testMasker()
	m.keys = func() (*secret.Keyring, error) { return keys, nil }
	if a, b := m.text(seal("one"), true), m.text(seal("one"), true); a != b {
		t.Errorf("the same key: %v and %v", a, b)
	}
	if a, b := m.text(seal("one"), true), m.text(seal("two"), true); a == b {
		t.Errorf("two keys look the same: %v", a)
	}
}

func TestSteadyRate(t *testing.T) {
	s := &Side{}
	answer := func(status, left, reset int) any {
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Authorization", "Bearer pxc_x")
		h := http.Header{}
		if status == 200 {
			h.Set("Ratelimit-Limit", "60")
			h.Set("Ratelimit-Remaining", strconv.Itoa(left))
			h.Set("Ratelimit-Reset", strconv.Itoa(reset))
		}
		out := obj{}
		s.steadyRate(req, &http.Response{StatusCode: status, Header: h}, out)
		return out["Ratelimit-Remaining"]
	}
	// From the fourth answer on, the server counts in the next minute. The
	// refusal before it was counted without saying so.
	toMinute := int(time.Until(time.Now().Truncate(time.Minute).Add(time.Minute)).Seconds()) + 1
	for i, test := range []struct {
		status, left, reset int
		want                any
	}{{200, 59, toMinute, "59"}, {200, 58, toMinute, "58"}, {403, 0, 0, nil}, {200, 59, toMinute + 60, "56"}, {200, 58, toMinute + 60, "55"}, {200, 58, toMinute + 60, "55"}} {
		if got := answer(test.status, test.left, test.reset); got != test.want {
			t.Errorf("answer %d: got %v, want %v", i, got, test.want)
		}
	}
}

func TestMaskAPITokens(t *testing.T) {
	m := testMasker()
	secret := "pxc_abcdefgh" + strings.Repeat("x", 35)
	if got, want := encode(m.value(obj{"secret": secret, "tokenPrefix": secret[:12], "z": "pxc_reader_h"}, true)),
		`{"secret":"<api token 1 of \"\">","tokenPrefix":"<start of <api token 1 of \"\">>","z":"pxc_reader_h"}`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if got, want := encode(m.value([]any{"AbcdefghIjklmnopqrst0", "abcdefghijklmnopqrst0@service-account.invalid"}, true)),
		`["<nanoid 2 of \"\">","<nanoid 2 of \"\"> in lower case@service-account.invalid"]`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestMaskRecoveryKeys(t *testing.T) {
	b64 := func(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }
	for in, want := range map[string]string{
		strings.Repeat("AB27-", 38) + "AB": "<recovery key>",
		strings.Repeat("AB27-", 37) + "AB": strings.Repeat("AB27-", 37) + "AB",
		b64(1600):                          "<public half of a recovery key>",
		b64(32) + "." + b64(1568) + "." + b64(12) + "." + b64(16) + "." + b64(32): "<sealed under a recovery key>",
	} {
		if got := testMasker().text(in, true); got != want {
			t.Errorf("%.20s: got %v", in, got)
		}
	}
	m := testMasker()
	m.fixed = map[string]string{"1a2b3c4d": "<key>"}
	if got := encode(m.value(obj{"1a2b3c4d": "1a2b3c4d", "x": "1a2b3c4d5"}, true)); got != `{"<key>":"<key>","x":"1a2b3c4d5"}` {
		t.Errorf("got %s", got)
	}
}

func TestMaskSignatures(t *testing.T) {
	m := testMasker()
	m.signatures = map[string]bool{"token": true}
	got := encode(m.value(obj{"token": "abcd", "other": obj{"token": ""}, "kind": "abcd"}, false))
	if want := `{"kind":"abcd","other":{"token":""},"token":"<signature of 4 characters>"}`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestFrames(t *testing.T) {
	got := encode(frames("Hi\x1e{\"a\":1}\nthere\x1ebroken\n\x1e{\"b\":2}\n"))
	if want := `["Hi",{"frame":{"a":1}},"there",{"frame":"broken frame: broken"},{"frame":{"b":2}}]`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if text, ok := lookup(obj{"a": list{obj{"b": "x"}}}, "a.0"); !ok || text != `{"b":"x"}` {
		t.Errorf("saves %s", text)
	}
}
