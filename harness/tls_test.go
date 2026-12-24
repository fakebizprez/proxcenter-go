package harness

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/harness/acmetest"
)

const tlPath = "/api/v1/settings/tls"

func init() {
	for name, steps := range map[string][]Step{"tls-settings": tlSettings(), "tls-install": tlCertificates(), "tls-acme": tlACME()} {
		scenarios[name], prepared[name] = steps, tlPrepare
	}
}

// tlRoot signs the certificate of the stand-in for a certificate authority.
var tlRoot = acmetest.NewAuthority("Harness Root")

// tlPrepare gives a side a port of its own for HTTPS, and makes it trust the
// stand-in for a certificate authority.
func tlPrepare(t testing.TB) map[string]string {
	file := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(file, []byte(tlRoot.PEM()), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return map[string]string{"NODE_EXTRA_CA_CERTS": file, "TLS_PORT": port}
}

var (
	tlFingerprint = regexp.MustCompile(`^([0-9A-F]{2}:){31}[0-9A-F]{2}$`)
	tlSerial      = regexp.MustCompile(`^[0-9A-F]{14,40}$`)
)

// tlStage signs people in, and teaches the masks what a certificate is.
func tlStage() []Step {
	steps := start([]idPerson{kepler, vera, tom})
	first := steps[1].Before
	steps[1].Before = func(t testing.TB, s *Side) {
		first(t, s)
		s.mask.numbers[s.Setting("TLS_PORT")] = "<tls port>"
		host, _ := os.Hostname()
		s.mask.hide(host, "<host name>")
		s.mask.describe = tlDescribe(s.mask)
	}
	return steps
}

func tlDescribe(m *masker) func(string, bool) (string, bool) {
	id := func(kind, value string, number bool) (string, bool) {
		if !number {
			return "<" + kind + ">", true
		}
		return m.id(kind, value), true
	}
	return func(s string, number bool) (string, bool) {
		switch {
		case tlFingerprint.MatchString(s):
			return id("fingerprint", s, number)
		case tlSerial.MatchString(s):
			return id("serial", s, number)
		case strings.HasPrefix(s, "-----BEGIN CERTIFICATE-----\n"):
			var all []string
			for rest := []byte(s); ; {
				var block *pem.Block
				if block, rest = pem.Decode(rest); block == nil {
					break
				}
				c, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					return "<broken certificate>", true
				}
				all = append(all, m.replace.Replace(fmt.Sprintf("subject %q, issuer %q, names %v %v, %d days, %v, authority %v %v, usage %d %v, %v", c.Subject, c.Issuer, c.DNSNames, c.IPAddresses,
					int(c.NotAfter.Sub(c.NotBefore).Hours()/24), tlKey(c.PublicKey), c.BasicConstraintsValid, c.IsCA, c.KeyUsage, c.ExtKeyUsage, c.SignatureAlgorithm)))
			}
			return "<certificate: " + strings.Join(all, "; ") + ">", true
		case strings.HasPrefix(s, "-----BEGIN") && strings.Contains(s, "PRIVATE KEY-----"):
			block, _ := pem.Decode([]byte(s))
			if block == nil {
				return "<broken private key>", true
			}
			key, _ := x509.ParsePKCS8PrivateKey(block.Bytes)
			return fmt.Sprintf("<%s: %v>", block.Type, tlKey(key)), true
		}
		return "", false
	}
}

func tlKey(key any) string {
	switch key := key.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", key.N.BitLen())
	case *rsa.PrivateKey:
		return fmt.Sprintf("RSA %d", key.N.BitLen())
	case *ecdsa.PublicKey:
		return "EC " + key.Params().Name
	case *ecdsa.PrivateKey:
		return "EC " + key.Params().Name
	}
	return fmt.Sprintf("%T", key)
}

func tlForm(change ...any) obj {
	form := obj{
		"enabled": false, "redirectHttp": false, "minVersion": "TLSv1.2", "source": "self_signed",
		"hsts": obj{"enabled": false, "maxAge": 15552000, "includeSubDomains": false, "preload": false},
		"acme": obj{"directoryUrl": "https://ca.lab.test/directory", "email": "", "domains": list{}, "renewBeforeDays": 30, "eab": nil,
			"challenge": "http-01", "dns": obj{"provider": nil, "credentials": obj{}, "validationDelaySeconds": 0}},
		"order":     obj{"status": "idle", "step": "", "startedAt": nil, "finishedAt": nil, "message": nil},
		"lastError": nil, "failureCount": 0, "nextAttemptAt": nil,
	}
	for i := 0; i < len(change); i += 2 {
		at, path := form, strings.Split(change[i].(string), ".")
		for _, p := range path[:len(path)-1] {
			at = at[p].(obj)
		}
		at[path[len(path)-1]] = change[i+1]
	}
	return form
}

func tlPut(name, as string, status int, change ...any) Step {
	return idSend(name, as, "PUT", tlPath, tlForm(change...), status)
}

// tlRow changes the stored settings.
func tlRow(set string) func(testing.TB, *Side) {
	return tnSQL(`UPDATE settings SET value = ` + set + ` WHERE key = 'tls'`)
}

const (
	tlWords = "Node shows the text of its JSON library. Go says less."
	tlError = "database.audit_logs.added.0.error_message"
)

// tlEmpty is for a step in which Node shows an empty page.
func (s Step) tlEmpty() Step {
	const why = "Node sends an empty page when a route fails outside its own handling. Go sends JSON."
	return s.cnAlso("body", why, "headers.Content-Type", why)
}

func tlSettings() []Step {
	pdns := obj{"apiUrl": "http://127.0.0.1:1", "apiKey": "pdns-secret", "extra": "dropped"}
	kept := obj{"apiUrl": "http://127.0.0.1:1", "apiKey": "", "serverId": " main "}
	return append(tlStage(),
		idGet("visitor reads", "", tlPath, 401),
		idGet("viewer reads", "vera", tlPath, 403),
		idGet("administrator of settings reads", "kepler", tlPath, 403),
		idGet("tenant administrator reads", "tom", tlPath, 403),
		idGet("read", "admin", tlPath, 200),
		tlPut("visitor saves", "", 401),
		tlPut("viewer saves", "vera", 403),
		tlPut("administrator of settings saves", "kepler", 403),
		tlPut("tenant administrator saves", "tom", 403),
		tlPut("save the same", "admin", 200),
		idSend("save nothing", "admin", "PUT", tlPath, obj{}, 400),
		idSend("save a list", "admin", "PUT", tlPath, list{}, 400),
		tnRaw("save no JSON", "admin", "PUT", tlPath, "{", 500).except("body.error", tlWords, tlError, tlWords),
		tlPut("save wrong values", "admin", 400, "enabled", "yes", "minVersion", "TLSv1", "hsts.maxAge", 60, "acme.directoryUrl", "http://ca", "acme.email", "x", "acme.domains", list{"a b", "ok.lab.test"}, "acme.renewBeforeDays", 0.5, "acme.dns.provider", "bind"),
		tlPut("save a binding without its key", "admin", 400, "acme.eab", obj{"kid": "kid-1", "hmacKey": ""}),
		tlPut("save a binding", "admin", 200, "source", "acme", "acme.email", "ops@lab.test", "acme.eab", obj{"kid": " kid-1 ", "hmacKey": " aG1hYw "}),
		tlPut("save another id of the binding", "admin", 200, "source", "acme", "acme.eab", obj{"kid": "kid-2", "hmacKey": ""}),
		tlPut("save the credentials of a name server", "admin", 200, "acme.domains", list{" pc.lab.test ", "*.lab.test"}, "acme.challenge", "dns-01", "acme.dns", obj{"provider": "powerdns", "credentials": pdns, "validationDelaySeconds": 5}),
		idGet("read them", "admin", tlPath, 200),
		tlPut("keep the credentials", "admin", 200, "acme.domains", list{"pc.lab.test", "*.lab.test"}, "acme.challenge", "dns-01", "acme.dns", obj{"provider": "powerdns", "credentials": kept, "validationDelaySeconds": 0}),
		tlPut("change to another provider", "admin", 200, "acme.dns", obj{"provider": "acmedns", "credentials": kept, "validationDelaySeconds": 0}),
		tlPut("save order fields of its own", "admin", 200, "order.status", "ok", "failureCount", 9, "nextAttemptAt", "2026-01-01T00:00:00.000Z").prepared(
			tlRow(`value || '{"failureCount": 3, "nextAttemptAt": "2030-01-01T00:00:00.000Z", "lastError": {"at": "2026-01-01T00:00:00.000Z", "message": "no"}}'`)),
		tlPut("change the names after a failure", "admin", 200, "acme.domains", list{"other.lab.test"}),
		tlPut("change the names while an order runs", "admin", 200, "acme.domains", list{"pc.lab.test"}).prepared(
			tlRow(`value || '{"order": {"status": "pending", "step": "order", "startedAt": "2026-01-01T00:00:00.000Z", "finishedAt": null, "message": null}}'`)),
		tlPut("turn HTTPS on", "admin", 200, "enabled", true, "hsts.enabled", true),
		idGet("read while HTTPS is on", "admin", tlPath, 200),
		tlPut("ask for TLS 1.3", "admin", 200, "enabled", true, "minVersion", "TLSv1.3"),
		tlPut("turn HTTPS off", "admin", 200),
		idGet("read after that", "admin", tlPath, 200).prepared(func(testing.TB, *Side) { time.Sleep(time.Second) }),
		idGet("a provider that is gone", "admin", tlPath, 200).prepared(tlRow(`jsonb_set(jsonb_set(value, '{acme,dns}', '{"provider": "route53", "credentials": {"key": "x"}, "validationDelaySeconds": 7}'), '{source}', '"acme"')`)),
		idGet("settings from before DNS", "admin", tlPath, 200).prepared(tlRow(`(value #- '{acme,dns}') #- '{acme,challenge}'`)),
		idGet("settings that make no sense", "admin", tlPath, 200).prepared(tlRow(`'{"enabled": "yes"}'`)),
		idGet("no settings", "admin", tlPath, 200).prepared(tnSQL(`DELETE FROM settings WHERE key = 'tls'`)),
		idGet("read without a database", "admin", tlPath, 0).lostSilently().with(func(s *Step) { s.Status = 0 }),
		tnLost("save without a database", "admin", tlPath).with(func(s *Step) { s.Method, s.JSON = "PUT", tlForm() }).tlEmpty(),
	)
}

// tlPEM makes certificates once for all steps of a run.
func tlPEM(s *Side) {
	if s.variables["leaf"] != "" {
		return
	}
	middle, other := acmetest.NewAuthority("Lab CA"), acmetest.NewAuthority("Other CA")
	pair := func(from, until time.Time) (string, string) {
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		der, _ := x509.MarshalPKCS8PrivateKey(key)
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: middle.SignFor(key.Public(), from, until, "pc.lab.test", "10.0.0.5")})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	v := s.variables
	v["leaf"], v["key"] = pair(time.Now().Add(-time.Hour), time.Now().Add(2400*time.Hour))
	v["old"], v["old key"] = pair(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2025, 4, 1, 0, 0, 0, 0, time.UTC))
	v["ca"], v["other ca"] = middle.PEM(), other.PEM()
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(ec)
	v["other key"] = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	v["locked"] = tlLocked
	for name, text := range v {
		if strings.HasPrefix(text, "-----") { // for a JSON body
			raw, _ := json.Marshal(text)
			v[name] = strings.Trim(string(raw), `"`)
		}
	}
}

// tlLocked is a key under the passphrase "secret", made for this test.
const tlLocked = `-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBDfg8nSBlttrP8Fhxh9
TGGbAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQwayDe3WyEiOrZodh
gNkchgSBkKcjJN+6EOeVi9rfHRLjJd28gPVeS1Hv7vnKgCbCAbQe/XSW89aOlV6A
bguaNlUy6jdm58uyelHdKmDbcHA7Hqd1NCpQWFgckd8LQI9L1Q5h4F8ub4t7SvIb
ksM5WCQBAZvIJSeaAxEOghoau/bb4WaGB1FybofT5PWD0xtrMgVBJeAqPTptKmBA
2XxYOWY4FA==
-----END ENCRYPTED PRIVATE KEY-----
`

func tlUpload(name, as string, status int, cert, chain, key string) Step {
	body := fmt.Sprintf(`{"certPem": %q, "keyPem": %q}`, cert, key)
	if chain != "" {
		body = fmt.Sprintf(`{"certPem": %q, "keyPem": %q, "chainPem": %q}`, cert, key, chain)
	}
	return tnRaw(name, as, "POST", tlPath+"/upload", strings.ReplaceAll(body, `\\n`, `\n`), status).prepared(func(_ testing.TB, s *Side) { tlPEM(s) })
}

func tlCertificates() []Step {
	const leaf, key, ca = "{{leaf}}", "{{key}}", "{{ca}}"
	make := func(name, as string, status int) Step {
		return idSend(name, as, "POST", tlPath+"/self-signed", nil, status)
	}
	activate := func(name, as, id string, status int) Step {
		return idSend(name, as, "POST", tlPath+"/certificates/"+id+"/activate", nil, status)
	}
	const openssl = "Node shows the text of its cryptography library. Go says the same in other words."
	return append(tlStage(),
		make("visitor makes one", "", 401),
		make("viewer makes one", "vera", 403),
		make("administrator of settings makes one", "kepler", 403),
		make("tenant administrator makes one", "tom", 403),
		make("make one", "admin", 200).tnSave("second", "certificate.id"),
		tlUpload("visitor brings one", "", 401, leaf, "", key),
		tlUpload("viewer brings one", "vera", 403, leaf, "", key),
		tlUpload("administrator of settings brings one", "kepler", 403, leaf, "", key),
		tlUpload("tenant administrator brings one", "tom", 403, leaf, "", key),
		tlUpload("bring one", "admin", 200, leaf, "", key).tnSave("third", "certificate.id"),
		tlUpload("bring one with its chain", "admin", 200, "Bag Attributes\\n"+leaf, "subject=x\\n"+ca, key),
		tlUpload("bring a bundle", "admin", 200, leaf+ca, " ", key),
		tlUpload("bring the key of another", "admin", 400, leaf, "", "{{other key}}"),
		tlUpload("bring one that ended", "admin", 400, "{{old}}", "", "{{old key}}"),
		tlUpload("bring the chain of another", "admin", 400, leaf, "{{other ca}}", key),
		tlUpload("bring the key in the place of the certificate", "admin", 400, leaf+key, "", key),
		tlUpload("bring the key in the chain", "admin", 400, leaf, key, key),
		tlUpload("bring no certificate", "admin", 400, "hello", "", key),
		tlUpload("bring a broken certificate", "admin", 400, "-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----", "", key),
		tlUpload("bring a broken bundle", "admin", 400, leaf+"-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----", "", key),
		tlUpload("bring no key", "admin", 400, leaf, "", "hello").except("body.error", openssl, tlError, openssl),
		tlUpload("bring a locked key", "admin", 400, leaf, "", "{{locked}}"),
		tlUpload("bring a certificate as the key", "admin", 400, leaf, "", leaf).except("body.error", openssl, tlError, openssl),
		idSend("bring nothing", "admin", "POST", tlPath+"/upload", obj{}, 400),
		tnRaw("bring no JSON", "admin", "POST", tlPath+"/upload", "{", 500).except("body.error", tlWords, tlError, tlWords),
		activate("visitor changes", "", "{{second}}", 401),
		activate("viewer changes", "vera", "{{second}}", 403),
		activate("administrator of settings changes", "kepler", "{{second}}", 403),
		activate("tenant administrator changes", "tom", "{{second}}", 403),
		activate("change to another", "admin", "{{second}}", 200),
		activate("change to one that is gone", "admin", "gone", 400),
		idGet("list them", "admin", tlPath+"/certificates", 200),
		make("make one without a database", "admin", 0).with(func(s *Step) { s.NoDatabase = true }).tlEmpty(),
		activate("change without a database", "admin", "{{third}}", 0).with(func(s *Step) { s.NoDatabase = true }).tlEmpty(),
		tlUpload("bring one without a database", "admin", 0, leaf, "", key).with(func(s *Step) { s.NoDatabase = true }).tlEmpty(),
	)
}

// tlServers starts the authority and a stand-in for the API of PowerDNS.
func tlServers(t testing.TB, s *Side) {
	ca := acmetest.New(t, tlRoot)
	ca.Known = true // or Node looks for the name servers of a name on the real network
	s.AddStandIn("ca", ca.URL, ca.Take)
	s.acme = ca
	var calls []string
	dns := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("X-API-Key"))
		switch r.URL.Path {
		case "/api/v1/servers/localhost/zones/lab.test.":
			_, _ = io.WriteString(w, `{"id": "lab.test.", "rrsets": []}`)
		case "/api/v1/servers/localhost/zones/denied.test.":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "not\n  yours")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(dns.Close)
	away := httptest.NewServer(nil)
	s.variables["away"] = strings.Replace(away.URL, "http:", "https:", 1)
	s.mask.hide(s.variables["away"], "<away>", strings.TrimPrefix(away.URL, "http://"), "<away host>")
	away.Close()
	s.AddStandIn("pdns", dns.URL, func() []string { seen := calls; calls = nil; return seen })
}

func tlACME() []Step {
	const orderPath, testPath = tlPath + "/acme/order", tlPath + "/acme/dns-test"
	post := func(name, as, path string, status int) Step { return idSend(name, as, "POST", path, nil, status) }
	setup := func(change ...any) func(testing.TB, *Side) {
		return func(t testing.TB, s *Side) {
			form := tlForm(append([]any{"source", "acme", "acme.directoryUrl", "{{ca}}/directory", "acme.email", "ops@lab.test", "acme.domains", list{"pc.lab.test", "10.0.0.5"}, "acme.challenge", "dns-01",
				"acme.dns", obj{"provider": "powerdns", "credentials": obj{"apiUrl": "{{pdns}}/", "apiKey": "{{sealed key}}"}, "validationDelaySeconds": 0}}, change...)...)
			keys, err := s.Keyring()
			if err != nil {
				t.Fatal(err)
			}
			for name, clear := range map[string]string{"sealed key": "pdns-secret", "sealed hmac": "aG1hYw"} {
				if s.variables[name], err = keys.Encrypt(clear); err != nil {
					t.Fatal(err)
				}
			}
			raw, _ := json.Marshal(form)
			tlRow(`'`+string(raw)+`'`)(t, s)
		}
	}
	order := func(name string, f ...func(testing.TB, *Side)) Step {
		step := post(name, "admin", orderPath, 202).prepared(f...)
		step.Wait = func(t testing.TB, s *Side) {
			for range 200 {
				var done bool
				if err := s.DB.QueryRow(t.Context(), `SELECT value->'order'->>'status' IN ('ok', 'error') FROM settings WHERE key = 'tls'`).Scan(&done); err != nil {
					t.Fatal(err)
				}
				if done {
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Error("the order never ends")
		}
		return step
	}
	challenge := func(name, path string, status int) Step { return idGet(name, "", path, status) }
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	refuse := func(what, kind, detail string) func(testing.TB, *Side) {
		return func(_ testing.TB, s *Side) {
			s.acme.Lock()
			defer s.acme.Unlock()
			s.acme.Refuse = func(asked string) (int, string, string) {
				if asked == what {
					return 403, kind, detail
				}
				return 0, "", ""
			}
		}
	}
	allow := func(_ testing.TB, s *Side) { s.acme.Lock(); defer s.acme.Unlock(); s.acme.Refuse = nil }
	const reach = "Go words a failed connection in its own way."
	return append(tlStage(),
		post("visitor orders", "", orderPath, 401).prepared(tlServers),
		post("viewer orders", "vera", orderPath, 403),
		post("administrator of settings orders", "kepler", orderPath, 403),
		post("tenant administrator orders", "tom", orderPath, 403),
		post("order for no name", "admin", orderPath, 400),
		post("visitor tests", "", testPath, 401),
		post("viewer tests", "vera", testPath, 403),
		post("administrator of settings tests", "kepler", testPath, 403),
		post("tenant administrator tests", "tom", testPath, 403),
		post("test for no name", "admin", testPath, 400),
		post("test", "admin", testPath, 200).prepared(setup("acme.domains", list{"pc.lab.test", "*.lab.test", "a.denied.test", "a.b.nowhere.test"})),
		post("test without a provider", "admin", testPath, 200).prepared(setup("acme.dns.provider", nil)),
		post("test without a key", "admin", testPath, 200).prepared(setup("acme.dns.credentials", obj{"apiUrl": "{{pdns}}"})),
		post("test with a wrong address", "admin", testPath, 200).prepared(setup("acme.dns.credentials", obj{"apiUrl": "pdns", "apiKey": "{{sealed key}}"})),
		order("order", setup("acme.domains", list{"pc.lab.test", "*.lab.test", "lab.test"})),
		idGet("read after the order", "admin", tlPath, 200),
		order("order again", setup()),
		order("order for a zone that is not ours", setup("acme.domains", list{"pc.lab.test", "a.denied.test"})),
		order("order after a failure", setup("acme.domains", list{"a.denied.test"}, "failureCount", 4)),
		order("order that the authority refuses", setup("acme.domains", list{"pc.lab.test"}), refuse("new-order", "rejectedIdentifier", "not this name")),
		order("order that cannot end", setup("acme.domains", list{"pc.lab.test"}), refuse("finalize", "badCSR", "not this request")),
		order("order without the account it wants", setup("acme.domains", list{"pc.lab.test"}), allow, func(_ testing.TB, s *Side) {
			s.acme.Lock()
			defer s.acme.Unlock()
			s.acme.KID, s.acme.HMAC = "kid-1", []byte("other")
		}),
		order("order with a wrong account", setup("acme.domains", list{"pc.lab.test"}, "acme.eab", obj{"kid": "kid-1", "hmacKey": "{{sealed hmac}}"})),
		order("order with an account", setup("acme.domains", list{"pc.lab.test"}, "acme.eab", obj{"kid": "kid-1", "hmacKey": "{{sealed hmac}}"}), func(_ testing.TB, s *Side) { s.acme.Lock(); defer s.acme.Unlock(); s.acme.HMAC = []byte("hmac") }),
		order("order by HTTP for a wildcard", setup("acme.domains", list{"*.lab.test"}, "acme.challenge", "http-01")),
		order("order while the authority is away", setup("acme.domains", list{"pc.lab.test"}, "acme.directoryUrl", "{{away}}/directory")).except(tlOrderMessage(reach)...),
		order("order after one that stopped", setup("acme.domains", list{"pc.lab.test"}, "acme.eab", obj{"kid": "kid-1", "hmacKey": "{{sealed hmac}}"}, "order.status", "pending", "order.startedAt", "2026-01-01T00:00:00.000Z")),
		post("order while one runs", "admin", orderPath, 409).prepared(setup("order.status", "pending", "order.startedAt", now)),
		post("order while another server does", "admin", orderPath, 409).prepared(setup(), tnSQL(`INSERT INTO tls_renew_leases (id, holder, held_until, updated_at) VALUES ('acme-renew', 'other', now() AT TIME ZONE 'UTC' + interval '1 hour', now())
			ON CONFLICT (id) DO UPDATE SET holder = 'other', held_until = excluded.held_until`)),
		challenge("the authority asks", "/api/acme/challenge/token-1", 200).prepared(tnSQL(`INSERT INTO tls_acme_challenges (token, key_authorization, domain, expires_at) VALUES
			('token-1', 'token-1.key', 'pc.lab.test', (now() AT TIME ZONE 'UTC') + interval '10 minutes'), ('token-2', 'token-2.key', 'pc.lab.test', (now() AT TIME ZONE 'UTC') - interval '1 minute')`)),
		challenge("the authority asks at its own address", "/.well-known/acme-challenge/token-1", 200).tnBut("cookies.0", "Node takes the address for a page and sets the language of the visitor."),
		challenge("the authority asks too late", "/.well-known/acme-challenge/token-2", 404),
		challenge("the authority asks for nothing", "/.well-known/acme-challenge/gone", 404),
		challenge("the authority asks without a database", "/.well-known/acme-challenge/token-1", 500).with(func(s *Step) { s.NoDatabase = true }).tlEmpty(),
		post("order without a database", "admin", orderPath, 0).with(func(s *Step) { s.NoDatabase = true }).tlEmpty(),
		post("test without a database", "admin", testPath, 0).with(func(s *Step) { s.NoDatabase = true }).tlEmpty(),
	)
}

func tlOrderMessage(reason string) []string {
	return []string{"database.audit_logs.added.1.error_message", reason, "database.settings.added.0.value.order.message", reason, "database.settings.added.0.value.lastError.message", reason}
}
