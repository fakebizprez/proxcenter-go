package audit

import "testing"

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		`{"b": 1.0, "a": {"password": "p", "tokenId": "i"}, "secret": ""}`: `{"b":1,"a":{"password":"[redacted]","tokenId":"i"},"secret":""}`,
		`[{"apiKey": "k"}]`: `[{"apiKey":"[redacted]"}]`, `null`: `null`, `{broken "password": "p"`: ``,
	} {
		if got := Redact(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
