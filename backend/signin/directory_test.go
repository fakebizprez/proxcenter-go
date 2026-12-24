package signin

import (
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// ldapServer is a small directory. It knows enough of the protocol for a
// sign-in: bind, search with one equality, and StartTLS.
type ldapServer struct {
	net.Listener
	cert     tls.Certificate
	startTLS bool // it knows StartTLS

	mu      sync.Mutex
	people  []person1
	filters []string
	binds   []string // name, and whether the connection was encrypted
}

type person1 struct {
	dn, password string
	attributes   map[string][]string
}

func newLDAP(t *testing.T, startTLS bool) (*ldapServer, string) {
	t.Helper()
	web := httptest.NewTLSServer(nil) // for its certificate
	cert := web.TLS.Certificates[0]
	web.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &ldapServer{Listener: l, cert: cert, startTLS: startTLS, people: []person1{
		{dn: "cn=reader,dc=example,dc=test", password: "read"},
		{dn: "uid=eve,ou=people,dc=example,dc=test", password: "eve-secret", attributes: map[string][]string{"uid": {"eve"}, "mail": {"Eve@Example.test"}, "cn": {"Eve"}, "memberOf": {"CN=Admins,ou=groups,dc=example,dc=test"}}},
		{dn: "uid=twin1,dc=example,dc=test", password: "x", attributes: map[string][]string{"uid": {"twin"}}},
		{dn: "uid=twin2,dc=example,dc=test", password: "x", attributes: map[string][]string{"uid": {"twin"}}},
		{dn: "uid=mute,dc=example,dc=test", password: "mute-secret", attributes: map[string][]string{"uid": {"mute"}}},
	}}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
}

func (s *ldapServer) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	encrypted := false
	for {
		p, err := ber.ReadPacket(conn)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, op := p.Children[0].Value.(int64), p.Children[1]
		answer := func(tag ber.Tag, code uint16, more ...*ber.Packet) {
			out := ber.NewSequence("")
			out.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
			body := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
			if more == nil {
				body.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), ""))
				body.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
				body.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
			}
			for _, m := range more {
				body.AppendChild(m)
			}
			out.AppendChild(body)
			_, _ = conn.Write(out.Bytes())
		}
		text := func(p *ber.Packet) string { return p.Data.String() }
		s.mu.Lock()
		people := s.people
		s.mu.Unlock()
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			name, password := text(op.Children[1]), text(op.Children[2])
			s.mu.Lock()
			s.binds = append(s.binds, name+map[bool]string{true: " encrypted", false: " clear"}[encrypted])
			s.mu.Unlock()
			// As a real one: without a password, everybody is let in as nobody.
			ok := password == "" || slices.ContainsFunc(people, func(p person1) bool { return p.dn == name && p.password == password })
			answer(ldap.ApplicationBindResponse, map[bool]uint16{true: ldap.LDAPResultSuccess, false: ldap.LDAPResultInvalidCredentials}[ok])
		case ldap.ApplicationSearchRequest:
			filter, err := ldap.DecompileFilter(op.Children[6])
			if err != nil {
				return
			}
			s.mu.Lock()
			s.filters = append(s.filters, filter)
			s.mu.Unlock()
			key, value, _ := strings.Cut(strings.Trim(filter, "()"), "=")
			for _, p := range people {
				if !slices.Contains(p.attributes[key], value) && key != "objectClass" {
					continue
				}
				list := ber.NewSequence("")
				for name, values := range p.attributes {
					one, set := ber.NewSequence(""), ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
					one.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, ""))
					for _, v := range values {
						set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, ""))
					}
					one.AppendChild(set)
					list.AppendChild(one)
				}
				answer(ldap.ApplicationSearchResultEntry, 0, ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, p.dn, ""), list)
				if key == "objectClass" {
					break
				}
			}
			answer(ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess)
		case ldap.ApplicationExtendedRequest:
			if !s.startTLS {
				answer(ldap.ApplicationExtendedResponse, ldap.LDAPResultProtocolError)
				continue
			}
			answer(ldap.ApplicationExtendedResponse, ldap.LDAPResultSuccess)
			safe := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{s.cert}})
			if safe.Handshake() != nil {
				return
			}
			conn, encrypted = safe, true
		default:
			return
		}
	}
}

func (s *ldapServer) change(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func (s *ldapServer) seen() (filters, binds []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	filters, binds = s.filters, s.binds
	s.filters, s.binds = nil, nil
	return filters, binds
}

func directoryCall(t *testing.T, k *api.Kit, s *ldapServer, ca string) {
	t.Helper()
	sealed, err := k.Keys.Encrypt("read")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `INSERT INTO ldap_config (id, enabled, url, bind_dn, bind_password_enc, base_dn, ca_cert, group_role_mapping, created_at, updated_at)
		VALUES ('default', true, $1, 'cn=reader,dc=example,dc=test', $2, 'dc=example,dc=test', $3, '[{"group":"admins","role":"role_super_admin"}]', now(), now())`, "ldap://"+s.Addr().String(), sealed, ca); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, `INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('role_viewer', 'Viewer', true, now(), now()) ON CONFLICT DO NOTHING`)
}

func withKeys(t *testing.T) *api.Kit {
	t.Helper()
	k := apitest.New(t)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestDirectory(t *testing.T) {
	k := withKeys(t)
	s, ca := newLDAP(t, true)
	directoryCall(t, k, s, ca)
	in := func(user, password string) (*person, error) {
		return withDirectory(apitest.Call(t, k, ""), user, password, "")
	}
	roles := func(email string) (out string) {
		t.Helper()
		if err := k.DB.QueryRow(t.Context(), `SELECT coalesce(string_agg(split_part(a.id, '_', 1) || ' ' || a.role_id, ', ' ORDER BY a.id), '') FROM rbac_user_roles a JOIN users u ON u.id = a.user_id WHERE u.email = $1`, email).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	p, err := in(" eve ", "eve-secret")
	if err != nil || p.email != "eve@example.test" || *p.name != "Eve" || p.via != "ldap" {
		t.Fatalf("a good sign-in: %+v %v", p, err)
	}
	if got := roles("eve@example.test"); got != "ldap role_super_admin" {
		t.Errorf("her roles are %q", got)
	}
	if filters, binds := s.seen(); !slices.Equal(filters, []string{"(uid=eve)"}) || !slices.Equal(binds, []string{"cn=reader,dc=example,dc=test encrypted", "uid=eve,ou=people,dc=example,dc=test encrypted"}) {
		t.Errorf("asked %q as %q", filters, binds)
	}

	// Someone who leaves the group loses its role.
	s.change(func() { s.people[1].attributes["memberOf"] = nil })
	if _, err := in("eve", "eve-secret"); err != nil || roles("eve@example.test") != "ldap role_viewer" {
		t.Errorf("without the group: %q %v", roles("eve@example.test"), err)
	}

	for name, tc := range map[string]struct{ user, password, reason string }{
		"wrong password": {"eve", "nope", "invalid_password"}, "unknown": {"bob", "nope", "user_not_found"}, "two entries": {"twin", "x", "directory_error"}, "no address": {"mute", "mute-secret", "directory_error"},
		"everybody": {"*", "eve-secret", "user_not_found"}, "a filter": {"eve)(uid=*", "eve-secret", "user_not_found"},
	} {
		if p, err := in(tc.user, tc.password); err != errInvalidLDAP {
			t.Errorf("%s: %+v %v", name, p, err)
		}
		var reason string
		if err := k.DB.QueryRow(t.Context(), `SELECT error_message FROM audit_logs WHERE action = 'login_failed' ORDER BY timestamp DESC, id DESC LIMIT 1`).Scan(&reason); err != nil || reason != tc.reason {
			t.Errorf("%s: the log says %q %v", name, reason, err)
		}
	}
	filters, _ := s.seen()
	if !slices.Contains(filters, `(uid=\2a)`) {
		t.Errorf("the filters were %q", filters)
	}
	if _, err := in("eve", ""); err == nil {
		t.Error("an empty password signs in")
	}
	apitest.Exec(t, k, `UPDATE ldap_config SET require_group = true, allowed_groups = '["Admins"]'`)
	if _, err := in("eve", "eve-secret"); err == nil || !strings.Contains(err.Error(), "authorized group") {
		t.Errorf("outside of the groups: %v", err)
	}
	s.change(func() { s.people[1].attributes["memberOf"] = []string{"cn=admins,ou=groups,dc=example,dc=test"} })
	if _, err := in("eve", "eve-secret"); err != nil {
		t.Errorf("in the group again: %v", err)
	}
	apitest.Exec(t, k, `UPDATE users SET enabled = false WHERE email = 'eve@example.test'`)
	if _, err := in("eve", "eve-secret"); err == nil {
		t.Error("a disabled account signs in")
	}
	apitest.Exec(t, k, `UPDATE ldap_config SET enabled = false`)
	if _, err := in("eve", "eve-secret"); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("switched off: %v", err)
	}
}

func TestDirectoryTakesAccounts(t *testing.T) {
	k := withKeys(t)
	s, ca := newLDAP(t, true)
	directoryCall(t, k, s, ca)
	in := func() error {
		_, err := withDirectory(apitest.Call(t, k, ""), "eve", "eve-secret", "")
		return err
	}
	apitest.Exec(t, k,
		`INSERT INTO users (id, email, role, password, created_at, updated_at) VALUES ('eve', 'eve@example.test', 'user', 'a hash', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('eve', 'default', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('by hand', 'eve', 'role_viewer', 'global', 'default', now())`)
	var via, dn string
	var password *string
	look := func() (roles int) {
		t.Helper()
		if err := k.DB.QueryRow(t.Context(), `SELECT auth_provider, coalesce(ldap_dn, ''), password, (SELECT count(*) FROM rbac_user_roles WHERE user_id = 'eve') FROM users WHERE id = 'eve'`).Scan(&via, &dn, &password, &roles); err != nil {
			t.Fatal(err)
		}
		return roles
	}
	if err := in(); err != nil {
		t.Fatal(err)
	}
	if n := look(); via != "ldap" || dn == "" || password != nil || n != 1 {
		t.Errorf("taken over as %q %q, password kept %v, %d roles", via, dn, password != nil, n)
	}
	// An account for emergencies keeps its password.
	apitest.Exec(t, k, `UPDATE users SET password = 'a hash', local_login_allowed = true WHERE id = 'eve'`)
	if err := in(); err != nil {
		t.Fatal(err)
	}
	if look(); password == nil {
		t.Error("the password for emergencies is gone")
	}
	// A second factor is asked for here too, and nothing changes without it.
	apitest.Exec(t, k, `UPDATE users SET totp_enabled = true, password = 'a hash', local_login_allowed = false WHERE id = 'eve'`)
	if err := in(); err == nil || err.Error() != "TOTP_REQUIRED" {
		t.Errorf("without the code: %v", err)
	}
	if _, err := withDirectory(apitest.Call(t, k, ""), "eve", "eve-secret", "000000"); err != errInvalidLDAP {
		t.Errorf("with a wrong code: %v", err)
	}
	if look(); password == nil {
		t.Error("the account changed before the code was right")
	}
	apitest.Exec(t, k, `UPDATE users SET totp_enabled = false WHERE id = 'eve'`)

	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'msp', now(), now())`,
		`INSERT INTO oidc_config (id, tenant_id, created_at, updated_at) VALUES ('t', 't', now(), now())`,
		`UPDATE users SET oidc_connection_id = 't', auth_provider = 'oidc' WHERE id = 'eve'`)
	if err := in(); err != errInvalidLDAP {
		t.Errorf("the account of a tenant's identity provider is taken over: %v", err)
	}
	apitest.Exec(t, k, `UPDATE users SET oidc_connection_id = NULL, service_account = true WHERE id = 'eve'`)
	if err := in(); err == nil {
		t.Error("a service account is taken over")
	}
}

func TestDirectoryIsEncrypted(t *testing.T) {
	s, ca := newLDAP(t, true)
	k := withKeys(t)
	d := directory{Address: "ldap://" + s.Addr().String(), Base: "dc=example,dc=test", Filter: userFilter, Email: "mail", Name: "cn", GroupAttribute: "memberOf", log: k.Log}
	check := func(d directory) error {
		_, err := d.check(t.Context(), "eve", "eve-secret")
		return err
	}
	if err := check(d); err == nil {
		t.Error("a certificate of nobody is good")
	}
	if _, binds := s.seen(); len(binds) > 0 {
		t.Errorf("signed in as %q before the certificate was good", binds)
	}
	trusted, blind := d, d
	trusted.CA, blind.Insecure = ca, true
	if err := errors.Join(check(trusted), check(blind)); err != nil {
		t.Error(err)
	}
	old, _ := newLDAP(t, false)
	d.Address = "ldap://" + old.Addr().String()
	if err := check(d); err != nil {
		t.Errorf("a directory without encryption: %v", err)
	}
	if _, binds := old.seen(); len(binds) != 2 || !strings.HasSuffix(binds[1], " clear") {
		t.Errorf("signed in as %q", binds)
	}
	for _, address := range []string{"http://x", "ldap:", "", "ldaps://" + old.Addr().String()} {
		d.Address = address
		if err := check(d); err == nil {
			t.Errorf("%q works", address)
		}
	}
}

func TestTryDirectory(t *testing.T) {
	k := withKeys(t)
	s, ca := newLDAP(t, true)
	directoryCall(t, k, s, ca)
	try := func(change map[string]any) (out struct {
		Success bool
		Error   string
		User    *struct {
			Email, Role string
			Allowed     bool
		}
	}, err error) {
		t.Helper()
		body := map[string]any{"url": "ldap://" + s.Addr().String(), "bind_dn": "cn=reader,dc=example,dc=test", "base_dn": "dc=example,dc=test", "ca_cert": ca, "group_role_mapping": `[{"group":"Admins","role":"role_super_admin"}]`}
		for k, v := range change {
			body[k] = v
		}
		raw, _ := json.Marshal(body)
		c := apitest.Call(t, k, string(raw))
		if err := tryLDAP(c); err != nil {
			return out, err
		}
		return out, json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &out)
	}
	if out, err := try(nil); err != nil || !out.Success {
		t.Errorf("good settings with the stored password: %+v %v", out, err)
	}
	if out, err := try(map[string]any{"test_username": "eve", "require_group": true, "allowed_groups": []string{"Others"}}); err != nil || !out.Success || out.User == nil || out.User.Email != "eve@example.test" || out.User.Role != "role_super_admin" || out.User.Allowed {
		t.Errorf("a user: %+v %+v %v", out, out.User, err)
	}
	if out, err := try(map[string]any{"bind_password": "wrong"}); err != nil || out.Success || out.Error == "" {
		t.Errorf("a wrong password: %+v %v", out, err)
	}
	if out, err := try(map[string]any{"test_username": "bob"}); err != nil || out.Success {
		t.Errorf("an unknown user: %+v %v", out, err)
	}
	// The stored password must not go to another directory.
	other, _ := newLDAP(t, false)
	if _, err := try(map[string]any{"url": "ldap://" + other.Addr().String()}); err == nil {
		t.Error("the stored password goes to another directory")
	}
	if _, binds := other.seen(); len(binds) > 0 {
		t.Errorf("another directory saw %q", binds)
	}
	var users int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM users`).Scan(&users); err != nil || users != 1 {
		t.Errorf("a check made accounts: %d %v", users, err)
	}
}
