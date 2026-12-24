package session

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// The tokens in testdata were made by NextAuth 4, with the secret "unit-secret".
func tokens(t testing.TB) map[string]string {
	t.Helper()
	raw, err := os.ReadFile("testdata/tokens.json")
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]string
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOpen(t *testing.T) {
	key, err := tokenKey("unit-secret")
	if err != nil {
		t.Fatal(err)
	}
	all, now := tokens(t), time.Now()
	c, err := open(key, all["good"], now)
	if err != nil || c.ID != "u1" || c.Email != "a@example.test" || c.SID != "s1" || c.MustEnroll2FA {
		t.Fatalf("a good token: %+v, %v", c, err)
	}
	if c, err := open(key, all["enroll"], now); err != nil || !c.MustEnroll2FA {
		t.Errorf("a token that asks for enrollment: %+v, %v", c, err)
	}

	other, _ := tokenKey("another secret")
	if _, err := open(other, all["good"], now); err == nil {
		t.Error("opened with the wrong secret")
	}
	if _, err := open(key, all["good"], now.AddDate(101, 0, 0)); err == nil {
		t.Error("opened after it expired")
	}
	parts := strings.Split(all["good"], ".")
	swap := func(i int, s string) string {
		p := append([]string(nil), parts...)
		p[i] = s
		return strings.Join(p, ".")
	}
	flip := func(s string) string {
		b, _ := base64.RawURLEncoding.DecodeString(s)
		b[0] ^= 1
		return base64.RawURLEncoding.EncodeToString(b)
	}
	header := func(s string) string { return swap(0, base64.RawURLEncoding.EncodeToString([]byte(s))) }
	for name, token := range map[string]string{
		"empty": "", "expired": all["expired"], "salted": all["salted"],
		"changed text": swap(3, flip(parts[3])), "changed tag": swap(4, flip(parts[4])), "changed nonce": swap(2, flip(parts[2])),
		"short tag": swap(4, "AAAA"), "short nonce": swap(2, "AAAA"), "with a key": swap(1, "AAAA"),
		"no algorithm": header(`{"alg":"none"}`), "other header": header(`{"enc":"A256GCM","alg":"dir"}`),
		"unsigned JWT": "eyJhbGciOiJub25lIn0.eyJpZCI6InUxIn0.",
	} {
		if _, err := open(key, token, now); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}

func TestCookieValue(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	for _, c := range []string{"s.10=c", "s.0=a", "s.2=b", "s.x=no", "other=no"} {
		name, value, _ := strings.Cut(c, "=")
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	if got := cookieValue(r, "s"); got != "abc" {
		t.Errorf("got %q", got)
	}
}

func FuzzOpen(f *testing.F) {
	key, _ := tokenKey("unit-secret")
	for _, token := range tokens(f) {
		f.Add(token)
	}
	good := tokens(f)
	f.Fuzz(func(t *testing.T, token string) {
		if _, err := open(key, token, time.Now()); err == nil && token != good["good"] && token != good["enroll"] {
			t.Errorf("opened %q", token)
		}
	})
}

func testSessions(t *testing.T) *Sessions {
	t.Helper()
	s, err := New(nil, nil, Config{Secret: "unit-secret"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestUnseal(t *testing.T) {
	s, all := testSessions(t), tokens(t)
	const state = "next-auth.state"
	c, err := s.Unseal(state, all["state"])
	if err != nil || c["value"] != "abc" || c["provider"] != "oidc" {
		t.Fatalf("a state NextAuth made: %v, %v", c, err)
	}
	// A cookie made for one thing must not work as another.
	for purpose, token := range map[string]string{"": all["state"], state: all["good"], "next-auth.pkce.code_verifier": all["state"]} {
		if _, err := s.Unseal(purpose, token); err == nil {
			t.Errorf("a token of another purpose opened as %q", purpose)
		}
	}
}

func TestSeal(t *testing.T) {
	s := testSessions(t)
	for _, purpose := range []string{"", "next-auth.state"} {
		claims := map[string]any{"id": "u1", "big": json.Number("9007199254740993"), "text": "<é>", "exp": 1, "nbf": time.Now().Add(time.Hour).Unix()}
		token, err := s.Seal(purpose, claims, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		c, err := s.Unseal(purpose, token)
		if err != nil || c["id"] != "u1" || c["text"] != "<é>" || c["big"] != json.Number("9007199254740993") || c["nbf"] != nil || c["jti"] == "" {
			t.Errorf("purpose %q: %v, %v", purpose, c, err)
		}
		if claims["exp"] != 1 {
			t.Error("the claims of the caller changed")
		}
		again, _ := s.Seal(purpose, claims, time.Hour)
		if again == token {
			t.Error("the same token twice")
		}
		s.now = func() time.Time { return time.Now().Add(time.Hour + 16*time.Second) }
		if _, err := s.Unseal(purpose, token); err == nil {
			t.Error("opened after it expired")
		}
		s.now = time.Now
	}
}
