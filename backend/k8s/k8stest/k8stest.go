// Package k8stest is a small Kubernetes API server for unit tests.
package k8stest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// Token is the only credential the server takes.
const Token = "test-token"

type object = map[string]any

// Server keeps objects by path and treats every kind alike. It listens on an
// address of this machine's network, since a cluster is never on a loopback
// address.
type Server struct {
	*httptest.Server

	mu      sync.Mutex
	objects map[string]object
	calls   []string
	refuse  map[string]int
	breaks  func(call string) Trouble
	answers map[string]http.HandlerFunc
	live    bool
	stuck   map[string]bool
	users   map[string]string
	// number is that of the last change, for versions and identifiers.
	number   int
	applied  map[string]object // what was applied, by path and by who did it
	logs     map[string]string // of pods, by the path that shows them
	operator *Postgres
}

// New starts a server.
func New(t *testing.T) *Server {
	t.Helper()
	s := &Server{objects: map[string]object{}, refuse: map[string]int{}, answers: map[string]http.HandlerFunc{}, applied: map[string]object{}, logs: map[string]string{}}
	l, err := net.Listen("tcp", net.JoinHostPort(address(t), "0"))
	if err != nil {
		t.Fatal(err)
	}
	s.Server = httptest.NewUnstartedServer(s)
	_ = s.Listener.Close()
	s.Listener = l
	s.TLS = &tls.Config{Certificates: []tls.Certificate{certificate(t, l.Addr().(*net.TCPAddr).IP)}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// certificate is one for the name of httptest and for the address of the server.
func certificate(t *testing.T, ip net.IP) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	about := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "k8stest"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"example.com"}, IPAddresses: []net.IP{ip}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, about, about, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}
}

func address(t *testing.T) string {
	all, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p.Addr().IsPrivate() {
			return p.Addr().String()
		}
	}
	t.Skip("this machine has no private address for a cluster")
	return ""
}

// CA returns the certificate of the server.
func (s *Server) CA() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
}

// Register stores the server as a cluster of the provider. It checks only the
// name of the certificate that httptest makes.
func (s *Server) Register(t *testing.T, k *api.Kit, id string) {
	t.Helper()
	sealed, err := k.Keys.Encrypt(Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, ca_data_pem, tls_server_name, credential_enc, credential_type, updated_at)
		VALUES ($1, 'default', $1, $2, $3, 'example.com', $4, 'token', now())`, id, s.URL, s.CA(), sealed); err != nil {
		t.Fatal(err)
	}
}

// Put stores objects, as pairs of a path and JSON. An empty text removes one.
func (s *Server) Put(t *testing.T, pairs ...string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 0; i < len(pairs); i += 2 {
		if pairs[i+1] == "" {
			delete(s.objects, pairs[i])
			continue
		}
		var o object
		if err := json.Unmarshal([]byte(pairs[i+1]), &o); err != nil {
			t.Fatal(err)
		}
		s.keep(pairs[i], o)
	}
	s.after()
}

// after lets the operator do its work.
func (s *Server) after() {
	if s.operator != nil {
		s.operator.work()
	}
}

func (s *Server) keep(path string, o object) {
	meta, _ := o["metadata"].(object)
	if meta == nil {
		meta = object{}
		o["metadata"] = meta
	}
	parts := strings.Split(path, "/")
	meta["name"] = parts[len(parts)-1]
	if i := slices.Index(parts, "namespaces"); i >= 0 && i+2 < len(parts) {
		meta["namespace"] = parts[i+1]
	}
	if s.live {
		s.lively(path, o)
	}
	s.objects[path] = o
}

// Log gives a pod a log.
func (s *Server) Log(pod, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs[pod+"/log"] = text
}

// Paths returns the paths of all objects that hold a text, sorted.
func (s *Server) Paths(text string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for p := range s.objects {
		if strings.Contains(p, text) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

// Object returns an object as JSON, or "".
func (s *Server) Object(path string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.objects[path]
	if !ok {
		return ""
	}
	raw, _ := json.Marshal(o)
	return string(raw)
}

// Refuse makes "METHOD path" fail with a status. 0 takes that away.
func (s *Server) Refuse(call string, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuse[call] = status
}

// Trouble is what happens to a change.
type Trouble int

const (
	Fine    Trouble = iota
	Refused         // it is not done, and the answer is 500
	Lost            // it is done, and the answer is 502
)

// Break asks f what happens to each change, right before it. nil ends that.
func (s *Server) Break(f func(call string) Trouble) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.breaks = f
}

// Answer gives "METHOD path" an answer of its own.
func (s *Server) Answer(call string, h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answers[call] = h
}

// Calls returns the calls since the last time, as "METHOD path".
func (s *Server) Calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.calls
	s.calls = nil
	return out
}

// User returns who the last "METHOD path" acted as, or "" for the credential
// itself.
func (s *Server) User(call string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.users[call]
}

// Changes is Calls without the reads.
func (s *Server) Changes() []string {
	return slices.DeleteFunc(s.Calls(), func(c string) bool { return strings.HasPrefix(c, "GET ") })
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	call := r.Method + " " + r.URL.Path
	s.mu.Lock()
	s.calls = append(s.calls, call)
	if s.users == nil {
		s.users = map[string]string{}
	}
	s.users[call] = r.Header.Get("Impersonate-User")
	own, status, breaks, trouble := s.answers[call], s.refuse[call], s.breaks, Fine
	s.mu.Unlock()
	if breaks != nil && r.Method != http.MethodGet {
		trouble = breaks(call)
	}
	switch {
	case r.Header.Get("Authorization") != "Bearer "+Token:
		w.WriteHeader(http.StatusUnauthorized)
	case trouble == Refused:
		w.WriteHeader(http.StatusInternalServerError)
	case trouble == Lost:
		s.serve(httptest.NewRecorder(), r)
		w.WriteHeader(http.StatusBadGateway)
	case status != 0:
		w.WriteHeader(status)
	case own != nil:
		own(w, r)
	case s.live && s.discover(w, r):
	default:
		s.serve(w, r)
	}
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := r.URL.Path
	answer := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	was, has := s.objects[path]
	var body object
	if r.Method != http.MethodGet {
		_ = json.NewDecoder(r.Body).Decode(&body)
		defer s.after()
	}
	applies := strings.HasPrefix(r.Header.Get("Content-Type"), "application/apply-patch+yaml")
	switch {
	case r.Method == http.MethodGet && s.logs[path] != "":
		_, _ = io.WriteString(w, s.logs[path])
	case r.Method == http.MethodGet && has:
		answer(http.StatusOK, was)
	case r.Method == http.MethodGet && isList(path):
		answer(http.StatusOK, s.listed(path, r.URL.Query().Get("labelSelector")))
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/eviction"):
		pod := strings.TrimSuffix(path, "/eviction")
		if s.objects[pod] == nil {
			answer(http.StatusNotFound, object{"reason": "NotFound"})
			return
		}
		delete(s.objects, pod)
		answer(http.StatusCreated, body)
	case r.Method == http.MethodPost && isList(path):
		meta, _ := body["metadata"].(object)
		name, _ := meta["name"].(string)
		if _, taken := s.objects[path+"/"+name]; taken {
			answer(http.StatusConflict, object{"reason": "AlreadyExists"})
			return
		}
		s.keep(path+"/"+name, body)
		answer(http.StatusCreated, body)
	case !has && !applies:
		answer(http.StatusNotFound, object{"reason": "NotFound"})
	case r.Method == http.MethodDelete:
		if only := text(body, "preconditions", "uid"); only != "" && only != text(was, "metadata", "uid") {
			answer(http.StatusConflict, object{"reason": "Conflict", "message": "the UID in the precondition does not match"})
			return
		}
		s.drop(path)
		answer(http.StatusOK, object{"kind": "Status", "apiVersion": "v1", "status": "Success"})
	case r.Method == http.MethodPut, r.Method == http.MethodPatch:
		now := body
		if r.Method == http.MethodPatch {
			if applies {
				if only := text(body, "metadata", "uid"); only != "" && only != text(was, "metadata", "uid") {
					answer(http.StatusConflict, object{"reason": "Conflict", "message": "uid mismatch"})
					return
				}
				by := path + " " + r.URL.Query().Get("fieldManager")
				was = without(was, s.applied[by], body)
				s.applied[by] = body
			}
			now = merge(was, body)
		} else if version := text(body, "metadata", "resourceVersion"); s.live && version != "" && version != text(was, "metadata", "resourceVersion") {
			answer(http.StatusConflict, object{"reason": "Conflict", "message": "the object has been modified"})
			return
		}
		if s.operator != nil {
			if why := s.operator.refuses(path, was, now); why != "" {
				answer(invalid(why))
				return
			}
		}
		s.keep(path, now)
		answer(http.StatusOK, now)
	}
}

// drop deletes an object with all that is in it and, in a live cluster, all that
// belonged to it.
func (s *Server) drop(path string) {
	inside := path + "/"
	if name, ok := strings.CutPrefix(path, "/api/v1/namespaces/"); ok && s.live && !strings.Contains(name, "/") {
		inside = "/namespaces/" + name + "/"
	}
	gone := map[string]bool{}
	for p, o := range s.objects {
		if p == path || strings.HasPrefix(p, path+"/") || strings.Contains(p, inside) {
			gone[text(o, "metadata", "uid")] = true
			delete(s.objects, p)
		}
	}
	delete(gone, "")
	if !s.live || len(gone) == 0 {
		return
	}
	var orphans []string
	for p, o := range s.objects {
		owners := items(o, "metadata", "ownerReferences")
		if len(owners) > 0 && !slices.ContainsFunc(owners, func(by any) bool { return !gone[text(by, "uid")] }) {
			orphans = append(orphans, p)
		}
	}
	for _, p := range orphans {
		s.drop(p)
	}
}

// without takes away what somebody applied before and does not apply any more.
func without(was, before, now object) object {
	out := maps.Clone(was)
	for key, old := range before {
		older, isObject := old.(object)
		have, _ := out[key].(object)
		wanted, still := now[key]
		switch {
		case isObject && have != nil:
			newer, _ := wanted.(object)
			if out[key] = without(have, older, newer); !still && len(out[key].(object)) == 0 {
				delete(out, key)
			}
		case !still:
			delete(out, key)
		}
	}
	return out
}

// isList tells a list from an object: after the group and version, a list has
// an odd number of parts.
func isList(path string) bool {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	skip := 2
	if parts[0] == "apis" {
		skip = 3
	}
	return len(parts) > skip && (len(parts)-skip)%2 == 1
}

func (s *Server) list(path, selector string) []any {
	at := strings.LastIndex(path, "/")
	base, plural := path[:at], path[at:]
	paths := make([]string, 0, len(s.objects))
	for p := range s.objects {
		inside, name, ok := cutLast(p)
		if !ok || name == "" || inside != path && !(strings.HasPrefix(inside, base+"/namespaces/") && strings.HasSuffix(inside, plural) && !strings.Contains(base, "/namespaces")) {
			continue
		}
		paths = append(paths, p)
	}
	slices.Sort(paths)
	out := []any{}
	for _, p := range paths {
		meta, _ := s.objects[p]["metadata"].(object)
		labels, _ := meta["labels"].(object)
		fits := true
		for part := range strings.SplitSeq(selector, ",") {
			if key, value, ok := strings.Cut(part, "="); ok && labels[key] != value {
				fits = false
			}
		}
		if fits {
			out = append(out, s.objects[p])
		}
	}
	return out
}

func cutLast(p string) (before, after string, ok bool) {
	i := strings.LastIndex(p, "/")
	if i < 0 {
		return "", "", false
	}
	return p[:i], p[i+1:], true
}

func merge(a, b object) object {
	out := object{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		inner, isObject := v.(object)
		switch old, _ := out[k].(object); {
		case v == nil:
			delete(out, k)
		case isObject:
			out[k] = merge(old, inner)
		default:
			out[k] = v
		}
	}
	return out
}
