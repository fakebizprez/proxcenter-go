package balancers

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

const certificates = "/vdcs/v1/balancer-certificates"

// issuer signs certificates for tests.
type issuer struct {
	cert *x509.Certificate
	key  crypto.Signer
	text string
}

type paper struct{ cert, key string }

func pemText(kind string, raw []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: raw}))
}

func newKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// issues makes a certificate signed by one above, or by itself. change may alter it.
func issues(t *testing.T, above *issuer, key crypto.Signer, change func(*x509.Certificate)) issuer {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	about := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Test"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour), BasicConstraintsValid: true}
	change(about)
	parent, by := about, key
	if above != nil {
		parent, by = above.cert, above.key
	}
	raw, err := x509.CreateCertificate(rand.Reader, about, parent, key.Public(), by)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return issuer{cert, key, pemText("CERTIFICATE", raw)}
}

func authority(c *x509.Certificate) {
	c.IsCA, c.KeyUsage, c.Subject.CommonName = true, x509.KeyUsageCertSign, "An authority"
}

func forNames(names ...string) func(*x509.Certificate) {
	return func(c *x509.Certificate) { c.DNSNames = names }
}

// paperOf makes a certificate with its key, as a tenant has it.
func paperOf(t *testing.T, above *issuer, names ...string) paper {
	t.Helper()
	i := issues(t, above, newKey(t), forNames(names...))
	return paper{i.text, keyText(t, i.key)}
}

func keyText(t *testing.T, key crypto.Signer) string {
	t.Helper()
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pemText("PRIVATE KEY", raw)
}

func (p paper) body(name string, changes ...object) object {
	out := object{"name": name, "certificate": p.cert, "privateKey": p.key}
	for _, c := range changes {
		for key, v := range c {
			out[key] = v
		}
	}
	return out
}

// pems returns the certificates on the disk of a machine, by their names.
func (s *stage) pems(vmid int) map[string]string {
	out := map[string]string{}
	s.lab.Open(vmid, func(in *lab.Inside) {
		for file, text := range in.Files {
			if name, is := strings.CutPrefix(file, secretFolder+"/"); is && strings.HasSuffix(name, ".pem") {
				out[strings.TrimSuffix(name, ".pem")] = text
				if in.Modes[file] != "600" {
					s.Errorf("%s of %d has the rights %s", file, vmid, in.Modes[file])
				}
			}
		}
	})
	return out
}

func TestCertificates(t *testing.T) {
	s := newStage(t)
	pool := s.opens()
	if err := s.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	root := issues(t, nil, newKey(t), authority)
	middle := issues(t, &root, newKey(t), authority)
	good := paperOf(t, &middle, "www.example.test", "*.shop.example.test")

	r := s.want(201, "ann", "POST", certificates, good.body(" shop ", object{"certificate": "Bag Attributes\n  localKeyID: 01\n" + good.cert, "chain": middle.text}), "Idempotency-Key", "c1")
	id := r.text("id")
	s.equal("the certificate", []any{r.body["name"], r.body["names"], r.body["usedBy"]}, "[shop [www.example.test *.shop.example.test] []]")
	if end, err := time.Parse(time.RFC3339, r.text("endsAt")); err != nil || time.Until(end) < 89*24*time.Hour {
		t.Errorf("it ends %s", r.text("endsAt"))
	}
	if again := s.want(201, "ann", "POST", certificates, good.body(" shop ", object{"certificate": "Bag Attributes\n  localKeyID: 01\n" + good.cert, "chain": middle.text}), "Idempotency-Key", "c1"); again.text("id") != id {
		t.Errorf("the same request made another one: %s", again.Body)
	}
	if got := s.names(`SELECT chain FROM balancer_certificates`)[0]; got != good.cert+middle.text {
		t.Errorf("stored is\n%s", got)
	}

	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	small := issues(t, &middle, weak, forNames("a.test"))
	_, odd, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	strange := issues(t, &middle, odd, forNames("a.test"))
	bad := func(change func(*x509.Certificate)) object {
		i := issues(t, &middle, newKey(t), change)
		return paper{i.text, keyText(t, i.key)}.body("bad")
	}
	many := object{"chain": strings.Repeat(middle.text, 10)}
	for name, tt := range map[string]struct {
		field string
		body  object
	}{
		"no name":                   {"name", good.body("")},
		"no certificate":            {"certificate", good.body("bad", object{"certificate": ""})},
		"something else":            {"certificate", good.body("bad", object{"certificate": "hello"})},
		"a key as the certificate":  {"certificate", good.body("bad", object{"certificate": good.key})},
		"a key beside it":           {"certificate", good.body("bad", object{"certificate": good.cert + good.key})},
		"a key in the chain":        {"chain", good.body("bad", object{"chain": good.key})},
		"no key":                    {"privateKey", good.body("bad", object{"privateKey": ""})},
		"the key of another":        {"privateKey", good.body("bad", object{"privateKey": paperOf(t, nil, "x.test").key})},
		"a key with a password":     {"privateKey", good.body("bad", object{"privateKey": strings.ReplaceAll(good.key, "PRIVATE KEY", "ENCRYPTED PRIVATE KEY")})},
		"a chain that does not fit": {"chain", good.body("bad", object{"chain": root.text})},
		"a chain that is too long":  {"chain", good.body("bad", many)},
		"one that has ended":        {"certificate", bad(func(c *x509.Certificate) { c.DNSNames, c.NotAfter = []string{"a.test"}, time.Now().Add(-time.Hour) })},
		"one that has not begun":    {"certificate", bad(func(c *x509.Certificate) { c.DNSNames, c.NotBefore = []string{"a.test"}, time.Now().Add(time.Hour) })},
		"one without a name":        {"certificate", bad(func(c *x509.Certificate) { c.Subject.CommonName = "" })},
		"one for signing mail": {"certificate", bad(func(c *x509.Certificate) {
			c.DNSNames, c.ExtKeyUsage = []string{"a.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}
		})},
		"one with a weak signature":   {"certificate", bad(func(c *x509.Certificate) { c.DNSNames, c.SignatureAlgorithm = []string{"a.test"}, x509.ECDSAWithSHA1 })},
		"a short key":                 {"privateKey", paper{small.text, keyText(t, weak)}.body("bad")},
		"a kind that browsers refuse": {"privateKey", paper{strange.text, keyText(t, odd)}.body("bad")},
		"a field nobody knows":        {"", good.body("bad", object{"key": good.key})},
	} {
		if r := s.ask("ann", "POST", certificates, tt.body); r.Code != 400 || r.text("code") != "INVALID" || fmt.Sprint(r.body["field"]) != tt.field {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	if r := s.ask("ann", "POST", certificates, good.body("shop")); r.Code != 409 || r.text("code") != "NAME_TAKEN" {
		t.Errorf("a name twice: %d %s", r.Code, r.Body)
	}

	// It serves, and the machines have it with its chain and its key. Only root reads it.
	own := paperOf(t, nil, "self.example.test")
	second := s.want(201, "ann", "POST", certificates, own.body("self")).text("id")
	b := s.make(asked(pool, object{"listeners": []object{door(object{"port": 443, "protocol": "https", "certificates": []string{id, second}})}}))
	if b.text("state") != "serving" {
		t.Fatalf("it is %s\n%s", b.Body, s.log(b.text("id")))
	}
	first, other := good.cert+middle.text+good.key, own.cert+own.key
	at := s.machines(b.text("id"))
	for _, vmid := range at {
		s.equal("the files", s.pems(vmid), map[string]string{sumOf(first): first, sumOf(other): other})
		if file := s.loaded(vmid); !strings.Contains(file, " crt "+sumOf(first)+".pem crt "+sumOf(other)+".pem\n") {
			t.Errorf("the first one does not answer when none fits:\n%s", file)
		}
	}
	if r := s.want(200, "vic", "GET", certificates, nil); !strings.Contains(r.Body.String(), `"usedBy":["web"]`) {
		t.Errorf("the list is %s", r.Body)
	}

	// New content for all its listeners, and the old one goes from the machines.
	holder := s.lab.Holders("203.0.113.10")[0]
	s.lab.Changes()
	next := paperOf(t, nil, "www.example.test", "new.example.test")
	r = s.want(200, "ann", "PUT", certificates+"/"+id, next.body("shop 2027"))
	s.equal("the new one", []any{r.body["name"], r.body["names"], r.body["usedBy"]}, "[shop 2027 [www.example.test new.example.test] [web]]")
	b = s.after(b.text("id"))
	if b.text("state") != "serving" || b.body["version"] != 1.0 {
		t.Errorf("it is %s\n%s", b.Body, s.log(b.text("id")))
	}
	if got := s.applied(); len(got) != 2 || got[1] != fmt.Sprint(holder) {
		t.Errorf("%d has the address, and the new one went to %q", holder, got)
	}
	for _, vmid := range at {
		s.equal("the files", s.pems(vmid), map[string]string{sumOf(next.cert + next.key): next.cert + next.key, sumOf(other): other})
	}
	// A new name alone is no work.
	s.lab.Changes()
	s.want(200, "ann", "PUT", certificates+"/"+id, object{"name": "shop"})
	if did := s.lab.Changes(); len(did) != 0 {
		t.Errorf("a new name changed %q", did)
	}
	if r := s.ask("ann", "PUT", certificates+"/"+id, object{"name": "shop", "certificate": next.cert}); r.Code != 400 || r.text("field") != "privateKey" {
		t.Errorf("a certificate without its key: %d %s", r.Code, r.Body)
	}
	if r := s.ask("ann", "PUT", certificates+"/"+id, object{"name": "self"}); r.Code != 409 {
		t.Errorf("the name of another one: %d %s", r.Code, r.Body)
	}

	// A machine that does not answer gets it from the job.
	s.lab.Change(at[0], func(g *lab.Guest) { g.Silent = true })
	s.want(200, "ann", "PUT", certificates+"/"+second, paperOf(t, nil, "self.example.test").body("self"))
	k8sruns.Of(s.Kit).Wait()
	if s.pems(at[0])[sumOf(other)] == "" {
		t.Error("a machine that does not answer has something else")
	}
	s.lab.Change(at[0], func(g *lab.Guest) { g.Silent = false })
	s.job()
	if s.pems(at[0])[sumOf(other)] != "" || len(s.pems(at[0])) != 2 {
		t.Errorf("after the job the machine has %d files", len(s.pems(at[0])))
	}

	// It stays while a listener names it.
	if r := s.ask("ann", "DELETE", certificates+"/"+id, nil); r.Code != 409 || r.text("code") != "IN_USE" || !strings.Contains(r.text("error"), "web") {
		t.Errorf("one that is used: %d %s", r.Code, r.Body)
	}
	b = s.want(200, "ann", "GET", mine+"/"+b.text("id"), nil)
	listener := b.body["listeners"].([]any)[0].(object)
	listener["certificates"] = []string{second}
	s.change(202, b, object{"listeners": []any{listener}})
	if b = s.after(b.text("id")); b.text("state") != "serving" || len(s.pems(at[0])) != 1 {
		t.Errorf("it is %s, with %d files", b.Body, len(s.pems(at[0])))
	}
	s.want(200, "ann", "DELETE", certificates+"/"+id, nil)
	if r := s.ask("ann", "DELETE", certificates+"/"+id, nil); r.Code != 404 {
		t.Errorf("deleted twice: %d", r.Code)
	}
	if got := s.names(`SELECT action || ' ' || resource_name || ' ' || (details->>'names') FROM audit_logs WHERE resource_type = 'balancer_certificate' AND status = 'success' AND action = 'create'`); !slices.Equal(got, []string{`create self ["self.example.test"]`, `create shop ["www.example.test", "*.shop.example.test"]`}) {
		t.Errorf("the log has %q", got)
	}
}

// A certificate of another virtual datacenter is not there: in the path, in a body, and
// also when a stored listener names it. Otherwise a tenant could serve with its key.
func TestForeignCertificate(t *testing.T) {
	s := newStage(t)
	pool := s.opens()
	if err := s.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	theirs := s.want(201, "bob", "POST", "/vdcs/v2/balancer-certificates", paperOf(t, nil, "bank.example.test").body("bank")).text("id")
	own := s.want(201, "ann", "POST", certificates, paperOf(t, nil, "shop.example.test").body("shop")).text("id")
	https := func(ids ...string) object {
		return object{"listeners": []object{door(object{"port": 443, "protocol": "https", "certificates": ids})}}
	}
	nothing := s.ask("ann", "POST", mine, asked(pool, https("nothing"))).Body.String()
	for _, user := range []string{"ann", "root"} {
		if r := s.ask(user, "POST", mine, asked(pool, https(own, theirs))); r.Code != 400 || r.Body.String() != nothing {
			t.Errorf("%s makes a balancer with it: %d %s", user, r.Code, r.Body)
		}
		for _, method := range []string{"PUT", "DELETE"} {
			if a, b := s.ask(user, method, certificates+"/"+theirs, object{"name": "mine"}), s.ask(user, method, certificates+"/nothing", object{"name": "mine"}); a.Code != 404 || a.Body.String() != b.Body.String() {
				t.Errorf("%s of a foreign one by %s: %d %s", method, user, a.Code, a.Body)
			}
		}
	}
	if r := s.want(200, "ann", "GET", certificates, nil); strings.Contains(r.Body.String(), "bank") {
		t.Errorf("the list has %s", r.Body)
	}
	b := s.make(asked(pool, https(own)))
	if b.text("state") != "serving" {
		t.Fatalf("it is %s\n%s", b.Body, s.log(b.text("id")))
	}
	before := s.pems(9002)
	s.exec(`UPDATE balancers SET listeners = jsonb_set(listeners, '{0,certificates}', '["` + own + `", "` + theirs + `"]')`)
	s.lab.Changes()
	if err := newJob(s.Kit).pass(t.Context()); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("a stored listener names a foreign one: %v", err)
	}
	if got := s.applied(); len(got) != 0 || fmt.Sprint(s.pems(9002)) != fmt.Sprint(before) {
		t.Errorf("it went to %q", got)
	}
}

// The key is in one place in the database, encrypted, and in a file of the machines. It is in no
// answer, log, audit row, command or run, also when somebody puts it into the wrong field.
func TestNoKeyLeaks(t *testing.T) {
	s := newStage(t)
	pool := s.opens()
	if err := s.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var told bytes.Buffer
	s.Log = slog.New(slog.NewTextHandler(writer(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return told.Write(p)
	}), &slog.HandlerOptions{Level: slog.LevelDebug}))
	p, next := paperOf(t, nil, "www.example.test"), paperOf(t, nil, "www.example.test")
	var answers []string
	ask := func(user, method, path string, body any, headers ...string) reply {
		r := s.ask(user, method, path, body, headers...)
		answers = append(answers, r.Body.String())
		return r
	}
	id := ask("ann", "POST", certificates, p.body("shop"), "Idempotency-Key", "k").text("id")
	ask("ann", "POST", certificates, p.body("shop"), "Idempotency-Key", "k")
	ask("ann", "POST", certificates, p.body("shop"))                                                // a name twice
	ask("ann", "POST", certificates, p.body("a", object{"certificate": p.key}))                     // the wrong field
	ask("ann", "POST", certificates, p.body("a", object{"certificate": p.cert + p.key}))            //
	ask("ann", "POST", certificates, p.body("a", object{"chain": p.key}))                           //
	ask("ann", "POST", certificates, p.body(p.key))                                                 // as its name
	ask("ann", "POST", certificates, p.body("a", object{"key": p.key}))                             // a field nobody knows
	ask("ann", "POST", certificates, p.body("a", object{"privateKey": p.key + "x", p.key: "x"}))    //
	ask("ann", "POST", certificates, `{"name": "a", "privateKey": "`+strings.TrimSpace(p.key)+`"}`) // no JSON
	ask("olga", "POST", certificates, p.body("a"))                                                  // who may not
	ask("ann", "PUT", certificates+"/"+id, p.body("a", object{"certificate": next.cert}))           // the key of another
	ask("ann", "PUT", certificates+"/nothing", p.body("a"))
	r := ask("ann", "POST", mine, asked(pool, object{"listeners": []object{door(object{"port": 443, "protocol": "https", "certificates": []string{id}})}}))
	k8sruns.Of(s.Kit).Wait()
	if b := ask("ann", "GET", mine+"/"+r.text("id"), nil); b.text("state") != "serving" {
		t.Fatalf("it is %s\n%s", b.Body, s.log(r.text("id")))
	}
	at := s.machines(r.text("id"))
	s.lab.Open(at[0], func(in *lab.Inside) { in.Refuses = "[ALERT] no" })
	s.lab.Open(at[1], func(in *lab.Inside) { in.Refuses = "[ALERT] no" })
	ask("ann", "PUT", certificates+"/"+id, next.body("shop"))
	k8sruns.Of(s.Kit).Wait()
	for _, path := range []string{certificates, mine, mine + "/" + r.text("id"), mine + "/" + r.text("id") + "/health", every, every + "/" + r.text("id")} {
		ask("root", "GET", path, nil)
	}
	s.exec(`UPDATE balancer_certificates SET key_enc = 'broken'`)
	broken := newJob(s.Kit).pass(t.Context())
	if broken == nil {
		t.Error("a key that cannot be opened is no mistake")
	}

	places := map[string]string{"what the job says": fmt.Sprint(broken), "an answer": strings.Join(answers, "\n"), "the log of the server": told.String(), "the commands": strings.Join(append(s.lab.Commands(at[0]), s.lab.Commands(at[1])...), "\n")}
	for _, table := range s.names(`SELECT table_name::text FROM information_schema.tables WHERE table_schema = 'public'`) {
		places["the table "+table] = s.names(`SELECT coalesce(string_agg(t::text, ' '), '') FROM "` + table + `" t`)[0]
	}
	if !strings.Contains(places["the table audit_logs"], "balancer_certificate") || len(answers) < 15 || told.Len() == 0 {
		t.Error("the search looks at nothing")
	}
	for _, key := range []string{p.key, next.key} {
		block, _ := pem.Decode([]byte(key))
		for _, part := range []string{strings.Split(key, "\n")[1][:40], strings.Split(key, "\n")[1][48:], strings.Split(key, "\n")[2][:16], base64.StdEncoding.EncodeToString([]byte(key))[:60], base64.StdEncoding.EncodeToString(block.Bytes)[8:48]} {
			for where, text := range places {
				if strings.Contains(text, part) {
					t.Errorf("a part of the key is in %s", where)
				}
			}
		}
	}
}

type writer func([]byte) (int, error)

func (w writer) Write(p []byte) (int, error) { return w(p) }
