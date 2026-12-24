package harness

import (
	"errors"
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
