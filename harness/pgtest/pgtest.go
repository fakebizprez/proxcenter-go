// Package pgtest gives a test its own PostgreSQL database with the schema the
// Node server creates. It starts a private server in a temporary folder, or
// uses the one named by PROXCENTER_TEST_DATABASE_URL.
package pgtest

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Server is a PostgreSQL server for tests.
type Server struct {
	admin string
	count atomic.Int64
}

// Start starts a private server, or uses PROXCENTER_TEST_DATABASE_URL.
func Start(t testing.TB) *Server {
	t.Helper()
	if admin := os.Getenv("PROXCENTER_TEST_DATABASE_URL"); admin != "" {
		return &Server{admin: admin}
	}
	return &Server{admin: start(t)}
}

// New returns a pool on a new migrated database, removed with the test.
func New(t testing.TB) *pgxpool.Pool {
	t.Helper()
	pool := Start(t).Create(t, "")
	migrate(t, pool)
	return pool
}

// Create makes a database, removed with the test. With a template name, it is
// an identical copy of that database, which must have no open connection.
func (s *Server) Create(t testing.TB, template string) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	name := fmt.Sprintf("proxcenter_test_%d_%d", os.Getpid(), s.count.Add(1))
	ident := pgx.Identifier{name}.Sanitize()
	sql := "CREATE DATABASE " + ident
	if template != "" {
		sql += " TEMPLATE " + pgx.Identifier{template}.Sanitize()
	}
	s.exec(t, sql)
	config, err := pgxpool.ParseConfig(s.admin)
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		s.exec(t, "DROP DATABASE "+ident+" WITH (FORCE)")
	})
	return pool
}

// AllowConnections opens or closes a database to everyone but this package,
// to test what happens when the server loses it.
func (s *Server) AllowConnections(t testing.TB, database string, allow bool) {
	t.Helper()
	s.exec(t, fmt.Sprintf("ALTER DATABASE %s ALLOW_CONNECTIONS %t", pgx.Identifier{database}.Sanitize(), allow))
	if !allow {
		s.exec(t, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1", database)
	}
}

func (s *Server) exec(t testing.TB, sql string, args ...any) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, s.admin)
	if err != nil {
		t.Errorf("connect to the test server: %v", err)
		return
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, sql, args...); err != nil {
		t.Errorf("%s: %v", sql, err)
	}
}

// URL is the address of the pool's database in the form Prisma reads.
func URL(pool *pgxpool.Pool) string {
	c := pool.Config().ConnConfig
	u := url.URL{Scheme: "postgresql", User: url.UserPassword(c.User, c.Password), Path: "/" + c.Database, RawQuery: "schema=public"}
	if c.Password == "" {
		u.User = url.User(c.User)
	}
	u.Host = net.JoinHostPort(c.Host, strconv.Itoa(int(c.Port)))
	return u.String()
}

func migrate(t testing.TB, pool *pgxpool.Pool) {
	t.Helper()
	_, self, _, _ := runtime.Caller(0)
	files, err := filepath.Glob(filepath.Join(filepath.Dir(self), "../../legacy/frontend/prisma/migrations/*/migration.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Prisma migrations found (%v)", err)
	}
	sort.Strings(files)
	for _, file := range files {
		sql, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(context.Background(), string(sql)); err != nil {
			t.Fatalf("migration %s: %v", filepath.Base(filepath.Dir(file)), err)
		}
	}
}

func start(t testing.TB) string {
	t.Helper()
	bin := findBin(t)
	// Not t.TempDir: its path is too long for a Unix socket.
	dir, err := os.MkdirTemp("", "pxcpg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	data := filepath.Join(dir, "data")
	run := func(name string, args ...string) error {
		cmd := exec.Command(filepath.Join(bin, name), args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %w\n%s", name, err, out)
		}
		return nil
	}
	if err := run("initdb", "-D", data, "-U", "postgres", "-A", "trust", "-E", "UTF8", "--no-sync"); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	logFile := filepath.Join(dir, "log")
	options := fmt.Sprintf("-c listen_addresses=127.0.0.1 -k %s -p %d -c fsync=off -c max_connections=200", dir, port)
	if err := run("pg_ctl", "-D", data, "-l", logFile, "-o", options, "-w", "start"); err != nil {
		detail, _ := os.ReadFile(logFile)
		t.Fatalf("%v\n%s", err, detail)
	}
	t.Cleanup(func() {
		if err := run("pg_ctl", "-D", data, "-m", "immediate", "-w", "stop"); err != nil {
			t.Error(err)
		}
	})
	return fmt.Sprintf("postgresql://postgres@127.0.0.1:%d/postgres?sslmode=disable", port)
}

func findBin(t testing.TB) string {
	t.Helper()
	dirs := []string{os.Getenv("PROXCENTER_TEST_PG_BIN"), "/opt/homebrew/opt/postgresql@16/bin", "/usr/lib/postgresql/16/bin"}
	if p, err := exec.LookPath("postgres"); err == nil {
		dirs = append(dirs, filepath.Dir(p))
	}
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, "initdb")); err == nil {
			return dir
		}
	}
	t.Fatal("PostgreSQL 16 is needed: install it, or set PROXCENTER_TEST_PG_BIN or PROXCENTER_TEST_DATABASE_URL")
	return ""
}
