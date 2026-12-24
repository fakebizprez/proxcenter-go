// Package ldaptest is a small LDAP directory for tests.
package ldaptest

import (
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// Server is a small directory. It knows enough of the protocol for a
// sign-in: bind, search with one equality, and StartTLS.
type Server struct {
	net.Listener
	cert     tls.Certificate
	startTLS bool // it knows StartTLS

	mu      sync.Mutex
	People  []Person
	filters []string
	binds   []string // name, and whether the connection was encrypted
}

// Person is an entry.
type Person struct {
	DN, Password string
	Attributes   map[string][]string
}

// Address is where the directory is.
func (s *Server) Address() string { return "ldap://" + s.Addr().String() }

// New starts a directory with a few people. It returns the certificate of its
// authority too.
func New(t testing.TB, startTLS bool) (*Server, string) {
	t.Helper()
	web := httptest.NewTLSServer(nil) // for its certificate
	cert := web.TLS.Certificates[0]
	web.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Listener: l, cert: cert, startTLS: startTLS, People: []Person{
		{DN: "cn=reader,dc=example,dc=test", Password: "read"},
		{DN: "uid=eve,ou=people,dc=example,dc=test", Password: "eve-secret", Attributes: map[string][]string{"uid": {"eve"}, "mail": {"Eve@Example.test"}, "cn": {"Eve"}, "memberOf": {"CN=Admins,ou=groups,dc=example,dc=test"}}},
		{DN: "uid=twin1,dc=example,dc=test", Password: "x", Attributes: map[string][]string{"uid": {"twin"}}},
		{DN: "uid=twin2,dc=example,dc=test", Password: "x", Attributes: map[string][]string{"uid": {"twin"}}},
		{DN: "uid=mute,dc=example,dc=test", Password: "mute-secret", Attributes: map[string][]string{"uid": {"mute"}}},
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

func (s *Server) serve(conn net.Conn) {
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
		people := s.People
		s.mu.Unlock()
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			name, password := text(op.Children[1]), text(op.Children[2])
			s.mu.Lock()
			s.binds = append(s.binds, name+map[bool]string{true: " encrypted", false: " clear"}[encrypted])
			s.mu.Unlock()
			// As a real one: without a password, everybody is let in as nobody.
			ok := password == "" || slices.ContainsFunc(people, func(p Person) bool { return p.DN == name && p.Password == password })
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
				if !slices.Contains(p.Attributes[key], value) && key != "objectClass" {
					continue
				}
				list := ber.NewSequence("")
				for name, values := range p.Attributes {
					one, set := ber.NewSequence(""), ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
					one.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, ""))
					for _, v := range values {
						set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, ""))
					}
					one.AppendChild(set)
					list.AppendChild(one)
				}
				answer(ldap.ApplicationSearchResultEntry, 0, ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, p.DN, ""), list)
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

// Change changes people while nobody asks.
func (s *Server) Change(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// Seen returns the filters and the names of sign-ins since the last call.
func (s *Server) Seen() (filters, binds []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	filters, binds = s.filters, s.binds
	s.filters, s.binds = nil, nil
	return filters, binds
}
