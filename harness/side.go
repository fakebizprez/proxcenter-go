// Package harness runs the same requests against two copies of ProxCenter and
// compares everything they do: the answer, the database, the calls to Proxmox
// and the commands sent over SSH.
package harness

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/migrate"
	"github.com/fakebizprez/proxcenter-go/backend/secret"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/harness/acmetest"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

const (
	appSecret     = "harness-app-secret"
	sessionSecret = "harness-nextauth-secret"
	setupToken    = "harness-setup-token"
)

// Tables that each process writes on a timer, whatever is asked of it.
var backgroundTables = map[string]bool{"encryption_key_holders": true, "scheduler_leases": true}

// Front answers instead of Node, or stands before it. It gets the address of
// Node, where nothing listens unless the lab is an original one.
type Front func(node string, s *Side) (http.Handler, error)

// Side is one complete copy of ProxCenter.
type Side struct {
	Name string
	URL  string
	DB   *pgxpool.Pool
	PVE  *PVE
	PBS  *PBS
	SSH  *SSH

	server    *pgtest.Server
	settings  map[string]string
	extra     map[string]string // from the lab
	stop      []func()
	log       *lockedBuffer
	clients   map[string]*http.Client
	variables map[string]string
	mask      *masker
	rates     map[string]rate
	tablesSQL string
	standIns  []standIn
	restart   func(testing.TB)
	acme      *acmetest.Server // of the scenarios about certificates
	node      string           // the address of Node, which runs only in an original lab
}

// standIn is one more server a side talks to, such as an identity provider.
type standIn struct {
	name string
	take func() []string // the calls since the last take
}

// AddStandIn compares the calls to one more server. {{name}} is its address in
// a step, and <name> in a recording.
func (s *Side) AddStandIn(name, address string, take func() []string) {
	s.standIns = append(s.standIns, standIn{name, take})
	s.variables[name] = address
	s.mask.hide(address, "<"+name+">", url.QueryEscape(address), "<"+name+" escaped>")
}

// Lab holds what the sides share: one database server and one prepared
// database, which every side gets an identical copy of.
type Lab struct {
	// Settings are added to the environment of every side.
	Settings map[string]string
	// Mask is pairs of a text and what stands for it in the results.
	Mask []string

	server   *pgtest.Server
	template string
	node     bool // with Node
}

// app is the folder of the built Node app. Another checkout can use the build of
// the first through the environment.
func app() string {
	if set := os.Getenv("PROXCENTER_REFERENCE"); set != "" {
		return set
	}
	_, self, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(self), "../.reference/legacy/frontend")
}

// Original returns a lab whose sides run Node, for recording.
func (l *Lab) Original() *Lab {
	lab := *l
	lab.node = true
	return &lab
}

// NewLab prepares the database. The one that Node is started on needs the app
// built by setup-reference.sh.
func NewLab(t testing.TB) *Lab {
	t.Helper()
	server := pgtest.Start(t)
	pool := server.Create(t, "")
	name := pool.Config().ConnConfig.Database
	ctx := context.Background()
	if err := errors.Join(migrate.Run(ctx, pool, slog.New(slog.DiscardHandler)), seed.Run(ctx, pool)); err != nil {
		t.Fatal(err)
	}
	// It looks as Prisma would have left it.
	if _, err := pool.Exec(ctx, `CREATE TABLE _prisma_migrations (id VARCHAR(36) PRIMARY KEY, checksum VARCHAR(64) NOT NULL, finished_at TIMESTAMPTZ, migration_name VARCHAR(255) NOT NULL, logs TEXT, rolled_back_at TIMESTAMPTZ, started_at TIMESTAMPTZ NOT NULL DEFAULT now(), applied_steps_count INTEGER NOT NULL DEFAULT 0);
		INSERT INTO _prisma_migrations (id, checksum, migration_name, finished_at, applied_steps_count) SELECT gen_random_uuid()::text, sum, name, now(), 1 FROM schema_migrations;
		DROP TABLE schema_migrations`); err != nil {
		t.Fatal(err)
	}
	addKeys(t, pool)
	holdJobs(t, pool)
	pool.Reset() // a template must have no connection
	return &Lab{server: server, template: name}
}

// configure sets what Node and Go must agree on.
func (s *Side) configure() {
	s.settings = map[string]string{
		"TZ":         "UTC", // Go runs inside the test, where the machine has another zone
		"APP_SECRET": appSecret, "NEXTAUTH_SECRET": sessionSecret, "NEXTAUTH_URL": s.URL, "APP_URL": s.URL,
		"PROXCENTER_SETUP_TOKEN":       setupToken,
		"TEMPLATE_CATALOG_AUTO_UPDATE": "false", "PVE_TIMEOUT_MS": "1500", "PVE_SLOW_READ_TIMEOUT_MS": "2000",
	}
	maps.Copy(s.settings, s.extra)
}

// Setting returns an environment variable of this side.
func (s *Side) Setting(name string) string { return s.settings[name] }

// Background runs f until the side stops.
func (s *Side) Background(f func(context.Context)) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); f(ctx) }()
	s.stop = append(s.stop, func() { cancel(); <-done })
}

// addKeys writes the keys of the install, sealed by the Go code. Node makes its
// own otherwise, but takes 30 seconds to use the first one.
func addKeys(t testing.TB, pool *pgxpool.Pool) {
	t.Helper()
	kek, err := secret.AppSecretKEK(appSecret)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []struct{ kid, purpose, clear string }{{"0a1b2c3d", "dek", "harness data key, 32 bytes long."}, {"pepper", "pepper", appSecret}} {
		wrapped, err := secret.Wrap(kek, []byte(k.clear))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(context.Background(), `INSERT INTO encryption_keys (kid, purpose, wrapped, kek_ref, state, activated_at) VALUES ($1, $2, $3, $4, 'active', now())`, k.kid, k.purpose, wrapped, secret.AppSecretKEKRef); err != nil {
			t.Fatal(err)
		}
	}
}

// holdJobs holds the leases of the jobs that read clusters by themselves, or
// their calls land in whatever step runs when a side is half a minute old.
func holdJobs(t testing.TB, pool *pgxpool.Pool) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `INSERT INTO scheduler_leases (name, holder, expires_at)
		SELECT unnest(ARRAY['gpu-usage-sampler', 'vdc-moves', 'load-log', 'uptime', 'change-log', 'reports', 'weaknesses', 'card-load', 'task-log', 'zones']), 'harness', '2100-01-01'`); err != nil {
		t.Fatal(err)
	}
}

func environment(extra ...string) []string {
	return append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "TZ=UTC", "NEXT_TELEMETRY_DISABLED=1"}, extra...)
}

// Start starts one side and waits until it answers.
func (l *Lab) Start(t testing.TB, name string, front Front) *Side {
	t.Helper()
	s := &Side{Name: name, extra: l.Settings, server: l.server, DB: l.server.Create(t, l.template), PVE: newPVE(t), PBS: newPBS(t), SSH: newSSH(t), log: &lockedBuffer{}, clients: map[string]*http.Client{}, variables: map[string]string{}}

	nodeListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nodeAddress := nodeListener.Addr().String()
	s.node = "http://" + nodeAddress
	s.URL = s.node
	if front != nil {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s.URL = "http://" + l.Addr().String()
		s.configure()
		var current atomic.Pointer[http.Handler]
		s.restart = func(t testing.TB) {
			s.stopBackground()
			handler, err := front("http://"+nodeAddress, s)
			if err != nil {
				t.Fatal(err)
			}
			current.Store(&handler)
		}
		s.restart(t)
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*current.Load()).ServeHTTP(w, r) })}
		go func() { _ = server.Serve(l) }()
		t.Cleanup(func() {
			_ = server.Close()
			s.stopBackground()
		})
	} else {
		s.configure() // not twice: the front already reads the settings
	}
	_, port, _ := net.SplitHostPort(nodeAddress)
	_ = nodeListener.Close()

	exited, kill := make(chan struct{}), func() {}
	start := func(t testing.TB) {
		cmd := exec.Command("node", "start.js")
		cmd.Dir, cmd.Stdout, cmd.Stderr = app(), s.log, s.log
		cmd.Env = environment("DATABASE_URL="+pgtest.URL(s.DB), "HOSTNAME=127.0.0.1", "PORT="+port)
		for name, value := range s.settings {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		exited, kill = done, func() { _ = cmd.Process.Kill(); <-done }
	}
	if l.node {
		if _, err := os.Stat(filepath.Join(app(), ".next/BUILD_ID")); err != nil {
			t.Fatal("the original app is not built: run harness/setup-reference.sh")
		}
		start(t)
	}
	if front == nil {
		s.restart = func(t testing.TB) {
			kill()
			start(t)
			s.awaitHealth(t, exited)
		}
	}
	t.Cleanup(func() {
		kill()
		if t.Failed() {
			t.Logf("log of %s:\n%s", name, s.log.String())
		}
	})

	sshPort := strconv.Itoa(s.SSH.Port)
	pve, _ := url.Parse(s.PVE.URL)
	self, _ := url.Parse(s.URL)
	pbs, _ := url.Parse(s.PBS.URL)
	s.mask = &masker{
		numbers: map[string]string{sshPort: "<ssh port>", pve.Port(): "<pve port>", pbs.Port(): "<pbs port>"},
		keys:    s.Keyring, ids: map[string]string{}, fixed: map[string]string{}, started: time.Now(),
	}
	// The longest first: a replacer tries them in order.
	s.mask.hide(l.Mask...)
	s.mask.hide(s.PVE.URL, "<pve>", s.PBS.URL, "<pbs>", pbs.Host, "<pbs host>", s.URL, "<self>", pve.Host, "<pve host>", self.Host, "<self host>", nodeAddress, "<self host>",
		"127.0.0.1:"+sshPort, "<ssh host>", s.DB.Config().ConnConfig.Database, "<database>", url.QueryEscape(s.URL), "<self escaped>")
	s.loadTables(t)
	if _, err := s.DB.Exec(context.Background(), `INSERT INTO ssh_host_keys (id, host, key_type, key_data, confirmed_at, last_used_at) VALUES ('harness', $1, $2, $3, now(), now())`,
		"127.0.0.1:"+sshPort, s.SSH.HostKey.Type(), s.SSH.HostKey.Marshal()); err != nil {
		t.Fatal(err)
	}
	s.awaitHealth(t, exited)
	return s
}

// awaitHealth waits until the side answers. exited is closed when its process
// ends.
func (s *Side) awaitHealth(t testing.TB, exited <-chan struct{}) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute) // hundreds of sides may start at once
	for {
		res, err := http.Get(s.URL + "/api/health")
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK && s.ready() {
				return
			}
		}
		select {
		case <-exited:
			t.Fatalf("%s stopped while starting", s.Name)
		case <-time.After(50 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not start (%v)", s.Name, err)
		}
	}
}

// Restart stops the server without a warning, as a crash does, and starts it
// again. On a side with a front that is the front.
func (s *Side) Restart(t testing.TB) {
	t.Helper()
	s.restart(t)
}

// busy changes with each call to the cluster and each command.
func (s *Side) busy() string {
	s.PVE.mu.Lock()
	calls := len(s.PVE.calls)
	s.PVE.mu.Unlock()
	s.SSH.mu.Lock()
	defer s.SSH.mu.Unlock()
	return fmt.Sprint(calls, " ", len(s.SSH.commands))
}

func (s *Side) stopBackground() {
	for _, stop := range s.stop {
		stop()
	}
	s.stop = nil
}

// ready waits for the first certificate and the settings of HTTPS, which the
// server stores in the background as the last thing it does when it starts.
func (s *Side) ready() bool {
	var stored bool
	err := s.DB.QueryRow(context.Background(), `SELECT EXISTS (SELECT FROM tls_certificates) AND EXISTS (SELECT FROM settings WHERE key = 'tls')`).Scan(&stored)
	return err == nil && stored
}

// Keyring opens the values this side has stored, with the Go code.
func (s *Side) Keyring() (*secret.Keyring, error) {
	kek, err := secret.AppSecretKEK(appSecret)
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.Query(context.Background(), `SELECT kid, wrapped, state FROM encryption_keys WHERE purpose = 'dek' AND kek_ref = $1`, secret.AppSecretKEKRef)
	if err != nil {
		return nil, err
	}
	keys, active := map[string][]byte{}, ""
	var kid, wrapped, state string
	_, err = pgx.ForEachRow(rows, []any{&kid, &wrapped, &state}, func() error {
		key, err := secret.Unwrap(kek, wrapped)
		if err != nil {
			return err
		}
		keys[kid] = key
		if state == "active" {
			active = kid
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return secret.NewKeyring(appSecret, keys, active)
}

// BreakDatabase cuts the server off from its database, or lets it back.
func (s *Side) BreakDatabase(t testing.TB, broken bool) {
	s.server.AllowConnections(t, s.DB.Config().ConnConfig.Database, !broken)
	s.DB.Reset() // this end was cut off as well
}

func (s *Side) loadTables(t testing.TB) {
	t.Helper()
	rows, err := s.DB.Query(context.Background(), `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	var parts []string
	for _, name := range names {
		if !backgroundTables[name] {
			parts = append(parts, fmt.Sprintf("SELECT '%s', to_jsonb(t)::text FROM %s t", name, pgx.Identifier{name}.Sanitize()))
		}
	}
	s.tablesSQL = strings.Join(parts, " UNION ALL ")
}

type snapshot map[string]map[string]int // table, row, count

func (s *Side) snapshot() (snapshot, error) {
	rows, err := s.DB.Query(context.Background(), s.tablesSQL)
	if err != nil {
		return nil, err
	}
	out := snapshot{}
	var table, row string
	_, err = pgx.ForEachRow(rows, []any{&table, &row}, func() error {
		if out[table] == nil {
			out[table] = map[string]int{}
		}
		out[table][row]++
		return nil
	})
	return out, err
}

func same(a, b snapshot) bool { return len(changes(a, b)) == 0 && len(changes(b, a)) == 0 }

// changes returns the rows of b that are not in a, by table.
func changes(a, b snapshot) map[string][]string {
	out := map[string][]string{}
	for table, rows := range b {
		for row, n := range rows {
			for range n - a[table][row] {
				out[table] = append(out[table], row)
			}
		}
	}
	return out
}

// settled waits until the database stops changing: some writes, such as the
// audit record, happen after the answer.
func (s *Side) settled() (snapshot, error) {
	last, err := s.snapshot()
	quiet := 0
	for range 40 {
		if err != nil {
			return nil, err
		}
		time.Sleep(50 * time.Millisecond)
		var next snapshot
		if next, err = s.snapshot(); err == nil && same(last, next) {
			if quiet++; quiet == 3 {
				return next, nil
			}
		} else {
			quiet = 0
		}
		last = next
	}
	return nil, fmt.Errorf("the database keeps changing")
}

func (s *Side) client(actor string) *http.Client {
	if s.clients[actor] == nil {
		jar, _ := cookiejar.New(nil)
		s.clients[actor] = &http.Client{Jar: jar, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return s.clients[actor]
}

// Headers that say how the answer was sent, not what it is.
var transportHeaders = map[string]bool{"Date": true, "Connection": true, "Keep-Alive": true, "Transfer-Encoding": true, "Content-Length": true, "Set-Cookie": true}

// Run sends one request and returns everything it caused, masked.
func (s *Side) Run(t testing.TB, step Step) obj {
	t.Helper()
	if step.Before != nil {
		step.Before(t, s)
	}
	before, err := s.settled()
	if err != nil {
		t.Fatalf("%s, before %q: %v", s.Name, step.Name, err)
	}
	s.PVE.take()
	s.PBS.take()
	s.SSH.take()
	for _, other := range s.standIns {
		other.take()
	}
	if step.NoDatabase {
		s.BreakDatabase(t, true)
	}
	s.mask.exact, s.mask.step, s.mask.count = true, step.Name, 0
	seen := s.send(t, step)
	if step.NoDatabase {
		s.BreakDatabase(t, false)
	}
	if step.Wait != nil {
		step.Wait(t, s)
	}
	after, err := s.settled()
	if err != nil {
		t.Fatalf("%s, after %q: %v", s.Name, step.Name, err)
	}

	s.mask.exact = false
	database := obj{}
	for name, rows := range map[string]map[string][]string{"removed": changes(after, before), "added": changes(before, after)} {
		for table, r := range rows {
			if database[table] == nil {
				database[table] = obj{}
			}
			database[table].(obj)[name] = r
		}
	}
	seen["database"] = s.maskRows(database)
	seen["proxmox"] = s.maskAll(s.PVE.take())
	seen["ssh"] = s.maskAll(s.SSH.take())
	if calls := s.PBS.take(); len(calls) > 0 {
		seen["backup server"] = s.maskAll(calls)
	}
	for _, other := range s.standIns {
		if calls := other.take(); len(calls) > 0 {
			seen[other.name] = s.maskAll(calls)
		}
	}
	return seen
}

func (s *Side) maskAll(texts []string) list {
	out := list{}
	for _, text := range texts {
		v, err := decode([]byte(text))
		if err != nil {
			v = text
		}
		out = append(out, s.mask.value(v, true))
	}
	return out
}

// maskRows puts rows in an order that does not depend on their ids, then
// numbers the ids.
func (s *Side) maskRows(database obj) obj {
	tables := make([]string, 0, len(database))
	for table := range database {
		tables = append(tables, table)
	}
	sort.Strings(tables)
	out := obj{}
	for _, table := range tables {
		t := obj{}
		for _, kind := range []string{"removed", "added"} {
			rows, _ := database[table].(obj)[kind].([]string)
			order := func(row string) string { v, _ := decode([]byte(row)); return encode(s.mask.value(v, false)) }
			sort.Slice(rows, func(i, j int) bool { return order(rows[i]) < order(rows[j]) })
			if len(rows) > 0 {
				t[kind] = s.maskAll(rows)
			}
		}
		out[table] = t
	}
	return out
}

func (s *Side) fill(text string) string {
	for name, value := range s.variables {
		text = strings.ReplaceAll(text, "{{"+name+"}}", value)
	}
	return text
}

func (s *Side) send(t testing.TB, step Step) obj {
	t.Helper()
	var body io.Reader
	contentType := ""
	switch {
	case step.Form != nil:
		form := url.Values{}
		for k, v := range step.Form {
			form.Set(k, s.fill(v))
		}
		body, contentType = strings.NewReader(form.Encode()), "application/x-www-form-urlencoded"
	case step.Raw != "":
		body, contentType = strings.NewReader(s.fill(step.Raw)), "application/json"
	case step.JSON != nil:
		body, contentType = strings.NewReader(s.fill(encode(step.JSON))), "application/json"
	}
	path := s.fill(step.Path)
	if strings.Contains(path, "{{") {
		t.Fatalf("%s, %q: %s has an unknown variable", s.Name, step.Name, path)
	}
	req, err := http.NewRequest(step.Method, s.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept-Encoding", "identity") // compression is not compared
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if step.Method != "GET" {
		req.Header.Set("Origin", s.URL)
	}
	if path == "/api/v1/auth/setup" {
		req.Header.Set("X-Setup-Token", setupToken)
	}
	for k, v := range step.Header {
		req.Header.Set(k, s.fill(v))
	}
	client := s.client(step.As)
	res, err := client.Do(req)
	if err != nil {
		return obj{"failed": "the request got no answer: " + s.mask.replace.Replace(err.Error())}
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return obj{"status": res.StatusCode, "failed": "the answer was cut off"}
	}
	if s.mask.learn != nil {
		s.mask.learn()
	}

	out := obj{"status": res.StatusCode}
	headers := obj{}
	for name, values := range res.Header {
		if !transportHeaders[name] {
			value := s.mask.replace.Replace(strings.Join(values, ", "))
			if name == "Vary" {
				if value = vary(value); value == "" {
					continue
				}
			}
			if n, err := strconv.Atoi(value); name == "Ratelimit-Reset" && err == nil && n >= 0 && n <= 60 {
				value = "<seconds to the next minute>"
			}
			headers[name] = s.mask.inURL(value, true)
		}
	}
	s.steadyRate(req, res, headers)
	out["headers"] = headers
	cookies := list{}
	for _, c := range res.Cookies() {
		expires := ""
		if !c.Expires.IsZero() {
			expires = time.Until(c.Expires).Round(time.Minute).String()
		}
		cookies = append(cookies, obj{"name": c.Name, "value": s.mask.text(c.Value, true), "path": c.Path, "domain": c.Domain, "maxAge": c.MaxAge, "expires in": expires, "httpOnly": c.HttpOnly, "secure": c.Secure, "sameSite": int(c.SameSite)})
	}
	out["cookies"] = cookies

	decoded, err := decode(raw)
	if strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		if stream, ok := events(string(raw)); ok {
			decoded, err = stream, nil
		}
	}
	if strings.HasPrefix(res.Header.Get("Content-Type"), "text/plain") && bytes.ContainsRune(raw, frameMark) {
		decoded, err = frames(string(raw)), nil
	}
	if err != nil {
		out["body"] = s.mask.page(s.mask.replace.Replace(string(raw)))
		if bytes.ContainsRune(raw, 0) {
			out["body"] = "binary " + hex.EncodeToString(raw)
		}
	} else {
		for name, path := range step.Save {
			value, ok := lookup(decoded, path)
			if !ok {
				t.Fatalf("%s, %q: no %s in %s", s.Name, step.Name, path, raw)
			}
			s.variables[name] = value
		}
		out["body"] = s.mask.value(decoded, true)
	}
	return out
}

// vary leaves out what Next.js adds for its own pages and for compression.
func vary(value string) string {
	var out []string
	for _, name := range strings.Split(value, ",") {
		switch name = strings.TrimSpace(name); strings.ToLower(name) {
		case "rsc", "next-router-state-tree", "next-router-prefetch", "next-router-segment-prefetch", "accept-encoding":
		default:
			out = append(out, name)
		}
	}
	return strings.Join(out, ", ")
}

func lookup(v any, path string) (string, bool) {
	for _, key := range strings.Split(path, ".") {
		switch t := v.(type) {
		case map[string]any:
			v = t[key]
		case []any:
			i, err := strconv.Atoi(key)
			if err != nil || i < 0 || i >= len(t) {
				return "", false
			}
			v = t[i]
		default:
			return "", false
		}
	}
	switch v.(type) {
	case nil:
		return "", false
	case map[string]any, []any:
		return encode(v), true
	}
	return fmt.Sprint(v), true
}

// The assistant streams its answer as text, with values between the lines:
// a mark, JSON and the end of the line.
const frameMark = '\x1e'

// frames takes such a stream apart.
func frames(text string) list {
	out := list{}
	for text != "" {
		words, rest, marked := strings.Cut(text, string(frameMark))
		if words != "" {
			out = append(out, words)
		}
		if !marked {
			break
		}
		frame, after, _ := strings.Cut(rest, "\n")
		v, err := decode([]byte(frame))
		if err != nil {
			v = "broken frame: " + frame
		}
		out, text = append(out, obj{"frame": v}), after
	}
	return out
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// rate follows one of the request limits of an API token.
type rate struct {
	ends    time.Time   // of the last minute whose count is known
	used    int         // requests counted in it
	silent  []time.Time // the end of the minute of each refusal since
	earlier int         // requests counted in the minutes before
}

// steadyRate rewrites how many requests a token has left, as if the scenario
// had run within one minute. The servers start counting again on the minute,
// whichever step that falls on. A refusal (403) counts too, but does not say
// what is left.
func (s *Side) steadyRate(req *http.Request, res *http.Response, headers obj) {
	auth := req.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer pxc_") {
		return
	}
	key := auth + " writes"
	if req.Method == http.MethodGet || req.Method == http.MethodHead {
		key = auth + " reads"
	}
	if s.rates == nil {
		s.rates = map[string]rate{}
	}
	r := s.rates[key]
	defer func() { s.rates[key] = r }()
	left, err := strconv.Atoi(res.Header.Get("Ratelimit-Remaining"))
	reset, err2 := strconv.Atoi(res.Header.Get("Ratelimit-Reset"))
	limit, err3 := strconv.Atoi(res.Header.Get("Ratelimit-Limit"))
	if err != nil || err2 != nil || err3 != nil {
		if res.StatusCode == http.StatusForbidden {
			r.silent = append(r.silent, time.Now().Truncate(time.Minute).Add(time.Minute))
		}
		return
	}
	ends := time.Now().Add(time.Duration(reset) * time.Second).Round(time.Minute)
	if ends.After(r.ends) {
		r.earlier += r.used
		for _, end := range r.silent {
			if end.Before(ends) {
				r.earlier++
			}
		}
	}
	r.ends, r.used, r.silent = ends, limit-left, nil
	headers["Ratelimit-Remaining"] = strconv.Itoa(left - r.earlier)
}
