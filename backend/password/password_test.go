package password

import (
	"strings"
	"testing"
)

// The tags come from crypto.argon2Sync in Node, with Node's parameters.
func TestHash(t *testing.T) {
	for password, tag := range map[string]string{
		"harness-password": "bDmPLlvmCgKUBcXrhVwm1Wnj9jlse6QkSY14B9hlbQk",
		"pässwörd €":       "o24ypxOehI9Yzt8CFVie9hH2/UJWBwXa7Dluhl7a19s",
	} {
		if got, want := hash(password, []byte("0123456789abcdef")), "$argon2id$v=19$m=19456,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$"+tag; got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
	a, b := Hash("x"), Hash("x")
	if a == b || !strings.HasPrefix(a, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Error(a, b)
	}
}
