package client

import (
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

func TestServer(t *testing.T) {
	server := servertest.Start(t)
	c, ctx := trusted(t, server), t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password))
	_, err := c.SignIn(ctx, "ada@example.test", password, "")
	must(err)

	keys, err := c.HostKeys(ctx)
	if err != nil || len(keys) != 0 {
		t.Errorf("host keys %+v %v", keys, err)
	}
	if err := c.ConfirmHostKey(ctx, "pve1:22", "SHA256:"+strings.Repeat("A", 43)); err == nil {
		t.Error("a key that no node showed is trusted")
	}
	if err := c.ForgetHostKey(ctx, "pve1"); err == nil {
		t.Error("a key that is not there is forgotten")
	}

	https, err := c.HTTPS(ctx)
	must(err)
	if https.On || https.Least != "TLSv1.2" || https.Order.ByDNS || https.Order.Directory == "" {
		t.Errorf("HTTPS of a new server %+v", https)
	}
	https.Least, https.Order.Domains, https.Order.ByDNS = "TLSv1.3", []string{"pc.example.test"}, true
	https.Order.Provider, https.Order.Fields = "powerdns", map[string]string{"apiUrl": "https://dns.example.test", "apiKey": "dns-secret"}
	must(c.SetHTTPS(ctx, https))
	https, err = c.HTTPS(ctx)
	must(err)
	if o := https.Order; https.Least != "TLSv1.3" || !o.ByDNS || !slices.Equal(o.Domains, []string{"pc.example.test"}) || o.Fields["apiUrl"] != "https://dns.example.test" || o.Fields["apiKey"] != "" {
		t.Errorf("HTTPS after the change %+v", https)
	}
	https.Order.Domains = []string{"not a domain"}
	if err := c.SetHTTPS(ctx, https); err == nil {
		t.Error("a wrong domain is stored")
	}
	// The server makes its first certificate while it starts.
	for range 100 {
		if first, err := c.Certificates(ctx); err != nil || len(first) == 1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	must(c.MakeCertificate(ctx))
	certs, err := c.Certificates(ctx)
	if err != nil || len(certs) != 2 {
		t.Fatalf("certificates %+v %v", certs, err)
	}
	old := certs[slices.IndexFunc(certs, func(v ServerCertificate) bool { return !v.Active })]
	must(c.UseCertificate(ctx, old.ID))
	certs, err = c.Certificates(ctx)
	if i := slices.IndexFunc(certs, func(v ServerCertificate) bool { return v.Active }); err != nil || i < 0 || certs[i].ID != old.ID {
		t.Errorf("after the choice %+v %v", certs, err)
	}
	if err := c.BringCertificate(ctx, "nonsense", "nonsense"); err == nil {
		t.Error("a text that is no certificate is taken")
	}

	state, err := c.Encryption(ctx)
	if err != nil || state.Provider.Kind != "appsecret" || len(state.Keys) != 1 || state.RecoveryKey {
		t.Errorf("keys %+v %v", state, err)
	}
	// The first key of a new server is still on its way to all processes.
	if err := c.NewKey(ctx); !state.Moving() || err == nil || !strings.Contains(err.Error(), "Try again") {
		t.Errorf("another key while one is on its way: %v", err)
	}
	first, err := c.RecoveryKey(ctx, false)
	must(err)
	if _, err := c.RecoveryKey(ctx, false); err == nil {
		t.Error("a recovery key is replaced without being asked to")
	}
	if second, err := c.RecoveryKey(ctx, true); err != nil || second == first || len(second) < 50 {
		t.Errorf("the second recovery key has %d letters, %v", len(second), err)
	}

	heard, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	defer heard.Close()
	lines := make(chan string, 1)
	go func() {
		conn, err := heard.Accept()
		if err != nil {
			return
		}
		b := make([]byte, 2000)
		n, _ := conn.Read(b)
		_ = conn.Close()
		lines <- string(b[:n])
	}()
	f := Forward{Name: "Archive", Host: "127.0.0.1", Port: heard.Addr().(*net.TCPAddr).Port, Transport: "tcp", Format: "rfc5424", Framing: "newline", Facility: 13, Categories: []string{}}
	must(c.TryForward(ctx, f))
	if line := <-lines; !strings.Contains(line, "ada@example.test") {
		t.Errorf("the syslog server heard %q", line)
	}
	_ = heard.Close()
	if err := c.TryForward(ctx, f); err == nil {
		t.Error("a syslog server that is gone took a line")
	}
	must(c.SetForwards(ctx, []Forward{f}))
	if all, err := c.Forwards(ctx); err != nil || len(all) != 1 || all[0].Name != "Archive" || all[0].ID == "" || all[0].On {
		t.Errorf("syslog servers %+v %v", all, err)
	}

	const phrase = "a-long-passphrase"
	if _, err := c.Export(ctx, "short"); err == nil {
		t.Error("a short passphrase is taken")
	}
	file, err := c.Export(ctx, phrase)
	must(err)
	if strings.Contains(string(file), "ada@example.test") {
		t.Error("the file can be read without the passphrase")
	}
	if _, err := c.Inspect(ctx, file, "another-passphrase"); err == nil || err.Error() != "The passphrase is wrong." {
		t.Errorf("a wrong passphrase: %v", err)
	}
	if v, err := c.Inspect(ctx, file, phrase); err != nil || v.Compatibility != "same" || len(v.Sections) == 0 {
		t.Errorf("the file holds %+v %v", v, err)
	}
	must(c.SetForwards(ctx, nil))
	must(c.Import(ctx, file, phrase))
	if all, err := c.Forwards(ctx); err != nil || len(all) != 1 {
		t.Errorf("after the restore %+v %v", all, err)
	}

	// None of this is for someone who may only look.
	must(c.AddAccount(ctx, "Bob", "bob@example.test", "another-horse-7"))
	all, err := c.Accounts(ctx)
	must(err)
	bob := all[slices.IndexFunc(all, func(v Account) bool { return v.Email == "bob@example.test" })]
	must(c.GiveRole(ctx, bob.ID, "role_viewer", "global", ""))
	b := trusted(t, server)
	_, err = b.SignIn(ctx, "bob@example.test", "another-horse-7", "")
	must(err)
	refused := map[string]error{"make a certificate": b.MakeCertificate(ctx), "make a key": b.NewKey(ctx), "forward the log": b.SetForwards(ctx, nil), "restore": b.Import(ctx, file, phrase)}
	_, refused["read HTTPS"] = b.HTTPS(ctx)
	_, refused["export"] = b.Export(ctx, phrase)
	_, refused["make a recovery key"] = b.RecoveryKey(ctx, true)
	for what, err := range refused {
		var no *Error
		if !errors.As(err, &no) || no.Status != http.StatusForbidden {
			t.Errorf("a viewer may %s: %v", what, err)
		}
	}
}
