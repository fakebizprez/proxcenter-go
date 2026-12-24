package audit

import "testing"

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		`{"b": 1.0, "a": {"password": "p", "tokenId": "i"}, "secret": ""}`: `{"b":1,"a":{"password":"[redacted]","tokenId":"i"},"secret":""}`,
		`[{"apiKey": "k"}]`: `[{"apiKey":"[redacted]"}]`, `null`: `null`,
		`{"http_proxy": "http://me:p%40w@proxy:3128", "a": ["see ftp://u:x@h/ and http://me@h/"]}`: `{"http_proxy":"http://me:[redacted]@proxy:3128","a":["see ftp://u:[redacted]@h/ and http://me@h/"]}`, `{broken "password": "p"`: ``,
	} {
		if got := Redact(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestAddress(t *testing.T) {
	for in, want := range map[string]string{
		"https://h/x.iso": "https://h/x.iso", "https://u:p@h:8/x.iso?sig=abc": "https://u:[redacted]@h:8/x.iso?[redacted]", "": "",
		"https://h/a@b:c": "https://h/a@b:c", "https://u:p/q@h/": "https://u:p/q@h/",
	} {
		if got := Address(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
