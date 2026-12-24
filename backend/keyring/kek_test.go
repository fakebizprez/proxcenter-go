package keyring

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var dek = []byte("0123456789abcdef0123456789abcdef")

func from(m map[string]string) settings { return func(name string) string { return m[name] } }

func file(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func with(m map[string]string, pairs ...string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	for i := 0; i < len(pairs); i += 2 {
		out[pairs[i]] = pairs[i+1]
	}
	return out
}

func roundTrip(t *testing.T, m map[string]string, ref string) {
	t.Helper()
	p, err := newProvider(from(m))
	if err != nil {
		t.Fatal(err)
	}
	if p.ref() != ref {
		t.Errorf("ref %q, want %q", p.ref(), ref)
	}
	wrapped, err := p.wrap(t.Context(), dek)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.unwrap(t.Context(), wrapped); err != nil || string(got) != string(dek) {
		t.Errorf("came back as %x, %v", got, err)
	}
}

func TestLocalProviders(t *testing.T) {
	v := load(t)
	app := map[string]string{"APP_SECRET": v.AppSecret}
	roundTrip(t, app, v.AppsecretKekRef)
	p, _ := newProvider(from(app))
	if got, err := p.unwrap(t.Context(), v.WrappedDek); err != nil || hex.EncodeToString(got) != v.DekHex {
		t.Errorf("Node's wrapping: %x, %v", got, err)
	}
	if _, err := p.unwrap(t.Context(), v.LegacyCiphertext); err == nil {
		t.Error("the key of the legacy values is used as a key-encrypting key")
	}
	raw, _ := hex.DecodeString(v.FileKekHex)
	for _, content := range []string{v.FileKekHex + "\n", string(raw)} {
		roundTrip(t, map[string]string{"PROXCENTER_KEK_PROVIDER": " file ", "PROXCENTER_KEK_FILE": file(t, content)}, v.FileKekRef)
	}
}

func TestRefusedSettings(t *testing.T) {
	vault := map[string]string{
		"PROXCENTER_KEK_PROVIDER": "vault", "PROXCENTER_KEK_VAULT_ADDR": "http://127.0.0.1:1", "PROXCENTER_KEK_VAULT_KEY": "k",
		"PROXCENTER_KEK_VAULT_ROLE_ID": "r", "PROXCENTER_KEK_VAULT_SECRET_ID": "s",
	}
	keyFile := func(content string) map[string]string {
		return map[string]string{"PROXCENTER_KEK_PROVIDER": "file", "PROXCENTER_KEK_FILE": file(t, content)}
	}
	for name, tt := range map[string]struct {
		env  map[string]string
		want string
	}{
		"no secret":       {nil, "APP_SECRET is missing"},
		"unknown":         {map[string]string{"PROXCENTER_KEK_PROVIDER": "hsm"}, "unknown KEK provider hsm"},
		"no file":         {map[string]string{"PROXCENTER_KEK_PROVIDER": "file"}, "PROXCENTER_KEK_FILE is required by the file KEK provider"},
		"short file":      {keyFile("abcd"), "invalid KEK file"},
		"file not in hex": {keyFile(strings.Repeat("z", 64)), "invalid KEK file"},
		"empty file":      {keyFile(""), "invalid KEK file"},
		"vault":           {map[string]string{"PROXCENTER_KEK_PROVIDER": "vault"}, "PROXCENTER_KEK_VAULT_ADDR is required"},
		"openbao":         {map[string]string{"PROXCENTER_KEK_PROVIDER": "openbao"}, "PROXCENTER_KEK_VAULT_ADDR is required"},
		"ovh":             {map[string]string{"PROXCENTER_KEK_PROVIDER": "ovh"}, "PROXCENTER_KEK_OVH_ENDPOINT is required"},
		"scaleway":        {map[string]string{"PROXCENTER_KEK_PROVIDER": "scaleway"}, "PROXCENTER_KEK_SCALEWAY_KEY_ID is required"},
		"no credential": {map[string]string{"PROXCENTER_KEK_PROVIDER": "scaleway", "PROXCENTER_KEK_SCALEWAY_REGION": "fr-par", "PROXCENTER_KEK_SCALEWAY_KEY_ID": "k"},
			"PROXCENTER_KEK_SCALEWAY_SECRET_KEY or PROXCENTER_KEK_SCALEWAY_SECRET_KEY_FILE is required"},
		"CA text":    {with(vault, "PROXCENTER_KEK_VAULT_CA_PEM", "not a certificate"), "the CA file holds no certificate"},
		"CA file":    {with(vault, "PROXCENTER_KEK_VAULT_CA_FILE", file(t, "not a certificate")), "the CA file holds no certificate"},
		"no CA file": {with(vault, "PROXCENTER_KEK_VAULT_CA_FILE", "/nonexistent"), "the CA file cannot be read"},
	} {
		if _, err := newProvider(from(tt.env)); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for want, path := range map[string]string{
		"PROXCENTER_KEK_VAULT_SECRET_ID_FILE cannot be read": "/nonexistent",
		"PROXCENTER_KEK_VAULT_SECRET_ID_FILE is empty":       file(t, " \n"),
	} {
		p, err := newProvider(from(with(vault, "PROXCENTER_KEK_VAULT_SECRET_ID", "", "PROXCENTER_KEK_VAULT_SECRET_ID_FILE", path)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.wrap(t.Context(), dek); err == nil || err.Error() != want {
			t.Errorf("%s: %v", want, err)
		}
	}
}

func TestPreviousProvider(t *testing.T) {
	v := load(t)
	env := map[string]string{
		"APP_SECRET": v.AppSecret, "PROXCENTER_KEK_PREVIOUS_PROVIDER": "file", "PROXCENTER_KEK_PREVIOUS_FILE": file(t, v.FileKekHex),
	}
	p, err := resolve(from(env), &record{})
	if err != nil || p.current.ref() != v.AppsecretKekRef || !slices.Equal(p.refs(), []string{v.AppsecretKekRef, v.FileKekRef}) {
		t.Errorf("from a file: %v", err)
	}
	p, err = resolve(from(with(env, "PROXCENTER_KEK_PREVIOUS_PROVIDER", "appsecret")), &record{Previous: json.RawMessage(`"base"`)})
	if err != nil || len(p.all) != 1 {
		t.Errorf("the same provider three times: %v", err)
	}
	if _, err := resolve(from(env), &record{Previous: json.RawMessage(`"other"`)}); err == nil {
		t.Error("read a damaged record")
	}
}

// call is one request a fake key service received.
type call struct {
	path   string
	header http.Header
	body   map[string]string
}

// fake starts a key service. Its ciphertext is the plaintext reversed.
func fake(t *testing.T, answer func(call) (int, any)) (string, *[]call) {
	t.Helper()
	var seen []call
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		c := call{path: r.URL.EscapedPath(), header: r.Header}
		_ = json.Unmarshal(raw, &c.body)
		seen = append(seen, c)
		status, body := answer(c)
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(s.Close)
	return s.URL, &seen
}

func reversed(s string) string {
	b := []byte(s)
	slices.Reverse(b)
	return string(b)
}

type object map[string]any

// fakeVault knows the tokens it gave out until revoked is called.
func fakeVault(t *testing.T) (env map[string]string, seen *[]call, revoke func()) {
	token := ""
	n := 0
	url, seen := fake(t, func(c call) (int, any) {
		if c.path == "/v1/auth/approle/login" {
			if c.body["role_id"] != "role-1" || c.body["secret_id"] != "secret-1" {
				return 400, object{"errors": []string{"invalid"}}
			}
			n++
			token = strings.Repeat("t", n)
			return 200, object{"auth": object{"client_token": token, "lease_duration": 600}}
		}
		if token == "" || c.header.Get("X-Vault-Token") != token {
			return 403, object{}
		}
		switch c.path {
		case "/v1/transit/encrypt/pxc-kek":
			return 200, object{"data": object{"ciphertext": "vault:v1:" + reversed(c.body["plaintext"])}}
		case "/v1/transit/decrypt/pxc-kek":
			return 200, object{"data": object{"plaintext": reversed(strings.TrimPrefix(c.body["ciphertext"], "vault:v1:"))}}
		}
		return 404, object{}
	})
	return map[string]string{
		"PROXCENTER_KEK_PROVIDER": "vault", "PROXCENTER_KEK_VAULT_ADDR": url + "/", "PROXCENTER_KEK_VAULT_KEY": "pxc-kek",
		"PROXCENTER_KEK_VAULT_ROLE_ID": "role-1", "PROXCENTER_KEK_VAULT_SECRET_ID_FILE": file(t, "secret-1\n"),
	}, seen, func() { token = "" }
}

func logins(seen []call) (n int) {
	for _, c := range seen {
		if c.path == "/v1/auth/approle/login" {
			n++
		}
	}
	return n
}

func TestVault(t *testing.T) {
	env, seen, revoke := fakeVault(t)
	roundTrip(t, env, "vault:transit/pxc-kek")
	if logins(*seen) != 1 {
		t.Errorf("%d logins for two calls", logins(*seen))
	}
	if got := (*seen)[1].body; len(got) != 1 || got["plaintext"] != base64.StdEncoding.EncodeToString(dek) {
		t.Errorf("sent %v", got)
	}

	*seen = nil
	p, _ := newProvider(from(with(env, "PROXCENTER_KEK_PROVIDER", "openbao", "PROXCENTER_KEK_VAULT_NAMESPACE", "team-a", "PROXCENTER_KEK_VAULT_MOUNT", "/transit/")))
	if _, err := p.wrap(t.Context(), dek); err != nil {
		t.Fatal(err)
	}
	revoke()
	if _, err := p.wrap(t.Context(), dek); err != nil || logins(*seen) != 2 {
		t.Errorf("a revoked token: %v, %d logins", err, logins(*seen))
	}
	for _, c := range *seen {
		if c.header.Get("X-Vault-Namespace") != "team-a" {
			t.Errorf("%s without the namespace", c.path)
		}
	}

	p, _ = newProvider(from(with(env, "PROXCENTER_KEK_VAULT_SECRET_ID_FILE", file(t, "wrong-secret"))))
	if _, err := p.unwrap(t.Context(), "vault:v1:x"); err == nil || err.Error() != "vault login: HTTP 400" {
		t.Errorf("a refused login: %v", err)
	}
}

func TestVaultCertificate(t *testing.T) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(object{"auth": object{"client_token": "t"}, "data": object{"plaintext": base64.StdEncoding.EncodeToString(dek)}})
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	defer s.Close()
	env := map[string]string{
		"PROXCENTER_KEK_PROVIDER": "vault", "PROXCENTER_KEK_VAULT_ADDR": s.URL, "PROXCENTER_KEK_VAULT_KEY": "k",
		"PROXCENTER_KEK_VAULT_ROLE_ID": "r", "PROXCENTER_KEK_VAULT_SECRET_ID": "s",
	}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
	for name, trusted := range map[string]map[string]string{
		"text": with(env, "PROXCENTER_KEK_VAULT_CA_PEM", ca), "file": with(env, "PROXCENTER_KEK_VAULT_CA_FILE", file(t, ca)),
	} {
		p, err := newProvider(from(trusted))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := p.unwrap(t.Context(), "x"); err != nil || string(got) != string(dek) {
			t.Errorf("CA as %s: %v", name, err)
		}
	}
	p, _ := newProvider(from(env))
	if _, err := p.unwrap(t.Context(), "x"); err == nil || err.Error() != "vault login: request failed" {
		t.Errorf("an unknown CA: %v", err)
	}
}

func TestTokenReuse(t *testing.T) {
	for lease, want := range map[float64]time.Duration{0: time.Hour, -1: time.Hour, 100: 80 * time.Second, 3600: 48 * time.Minute, 7200: time.Hour} {
		if got := tokenReuse(lease); got != want {
			t.Errorf("%v: %v", lease, got)
		}
	}
}

func TestOVH(t *testing.T) {
	url, _ := fake(t, func(c call) (int, any) {
		if c.header.Get("Authorization") != "Bearer pat-1" || c.body["context"] != "proxcenter/kek/v1" {
			return 403, object{}
		}
		switch c.path {
		case "/api/okms-1/v1/servicekey/key-1/encrypt":
			return 200, object{"ciphertext": reversed(c.body["plaintext"])}
		case "/api/okms-1/v1/servicekey/key-1/decrypt":
			return 200, object{"plaintext": reversed(c.body["ciphertext"])}
		}
		return 404, object{}
	})
	env := map[string]string{
		"PROXCENTER_KEK_PROVIDER": "ovh", "PROXCENTER_KEK_OVH_ENDPOINT": url + "/", "PROXCENTER_KEK_OVH_OKMS_ID": "okms-1", "PROXCENTER_KEK_OVH_KEY_ID": "key-1",
	}
	roundTrip(t, with(env, "PROXCENTER_KEK_OVH_TOKEN", "pat-1"), "ovh:okms-1/key-1")
	roundTrip(t, with(env, "PROXCENTER_KEK_OVH_TOKEN_FILE", file(t, "pat-1\n")), "ovh:okms-1/key-1")
	p, _ := newProvider(from(with(env, "PROXCENTER_KEK_OVH_TOKEN", "pat-wrong")))
	if _, err := p.wrap(t.Context(), dek); err == nil || err.Error() != "ovh kms: HTTP 403" {
		t.Errorf("a refused token: %v", err)
	}
}

func TestScaleway(t *testing.T) {
	url, _ := fake(t, func(c call) (int, any) {
		if c.header.Get("X-Auth-Token") != "scw-secret" || c.body["associated_data"] != base64.StdEncoding.EncodeToString([]byte("proxcenter/kek/v1")) {
			return 403, object{}
		}
		switch c.path {
		case "/key-manager/v1alpha1/regions/fr-par/keys/key-1/encrypt":
			return 200, object{"key_id": "key-1", "ciphertext": reversed(c.body["plaintext"])}
		case "/key-manager/v1alpha1/regions/fr-par/keys/key-1/decrypt":
			return 200, object{"key_id": "key-1", "plaintext": reversed(c.body["ciphertext"])}
		}
		return 404, object{}
	})
	roundTrip(t, map[string]string{
		"PROXCENTER_KEK_PROVIDER": "scaleway", "PROXCENTER_KEK_SCALEWAY_API": url, "PROXCENTER_KEK_SCALEWAY_REGION": "fr-par",
		"PROXCENTER_KEK_SCALEWAY_KEY_ID": "key-1", "PROXCENTER_KEK_SCALEWAY_SECRET_KEY_FILE": file(t, "scw-secret"),
	}, "scaleway:fr-par/key-1")
}

func TestKeyServiceFailures(t *testing.T) {
	calls, failures := 0, 0
	var body any
	url, _ := fake(t, func(call) (int, any) {
		if calls++; calls <= failures {
			return 503, object{}
		}
		return 200, body
	})
	p, err := newProvider(from(map[string]string{
		"PROXCENTER_KEK_PROVIDER": "ovh", "PROXCENTER_KEK_OVH_ENDPOINT": url, "PROXCENTER_KEK_OVH_OKMS_ID": "o", "PROXCENTER_KEK_OVH_KEY_ID": "k", "PROXCENTER_KEK_OVH_TOKEN": "t",
	}))
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		failures, calls int
		body            any
		want            string
	}{
		"two failures":   {2, 3, object{"ciphertext": "x"}, ""},
		"three failures": {3, 3, object{"ciphertext": "x"}, "ovh kms: HTTP 503"},
		"no ciphertext":  {0, 1, object{}, "ovh kms: no ciphertext in the answer"},
		"not an object":  {0, 1, "x", "ovh kms: unreadable answer"},
	} {
		calls, failures, body = 0, tt.failures, tt.body
		_, err := p.wrap(t.Context(), dek)
		if (err == nil) != (tt.want == "") || err != nil && err.Error() != tt.want || calls != tt.calls {
			t.Errorf("%s: %v after %d calls", name, err, calls)
		}
	}
	body = object{"plaintext": "?"}
	if _, err := p.unwrap(t.Context(), "x"); err == nil {
		t.Error("read a plaintext that is not base64")
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	calls = 0
	if _, err := p.wrap(gone, dek); err == nil || calls != 0 {
		t.Errorf("a caller that gave up: %v after %d calls", err, calls)
	}
}

// Once held, a key does not need the key service again.
func TestAsksTheKeyServiceOnce(t *testing.T) {
	i := newInstall(t)
	env, seen, _ := fakeVault(t)
	i.env = with(env, "APP_SECRET", i.AppSecret)
	k := i.process()
	i.beat(k)
	i.refresh(k)
	n := len(*seen)
	i.refresh(k)
	i.beat(k)
	if n != 5 || len(*seen) != n { // a login, two wrappings, two unwrappings
		t.Errorf("%d calls, then %d", n, len(*seen))
	}
}
