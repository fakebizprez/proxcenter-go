// Package pgtest gives a test its own PostgreSQL database with the schema the
// Node server creates. It starts a private server in a temporary folder, or
// uses the one named by PROXCENTER_TEST_DATABASE_URL.
package pgtest

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// New returns a pool on a new migrated database, removed with the test.
func New(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	admin := os.Getenv("PROXCENTER_TEST_DATABASE_URL")
	if admin == "" {
		admin = start(t)
	}
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatalf("connect to the test server: %v", err)
	}
	defer conn.Close(ctx)
	name := fmt.Sprintf("proxcenter_test_%d_%s", os.Getpid(), strings.ToLower(strings.Map(alnum, t.Name())))
	if len(name) > 60 {
		name = name[:60]
	}
	ident := pgx.Identifier{name}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+ident); err != nil {
		t.Fatalf("create the test database: %v", err)
	}
	config, err := pgxpool.ParseConfig(admin)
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
		if conn, err := pgx.Connect(ctx, admin); err == nil {
			defer conn.Close(ctx)
			if _, err := conn.Exec(ctx, "DROP DATABASE "+ident+" WITH (FORCE)"); err != nil {
				t.Errorf("drop the test database: %v", err)
			}
		}
	})
	migrate(t, pool)
	return pool
}

func alnum(r rune) rune {
	if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
		return r
	}
	return '_'
}

func migrate(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	_, self, _, _ := runtime.Caller(0)
	files, err := filepath.Glob(filepath.Join(filepath.Dir(self), "../../../legacy/frontend/prisma/migrations/*/migration.sql"))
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

func start(t *testing.T) string {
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
	options := fmt.Sprintf("-c listen_addresses='' -k %s -p %d -c fsync=off", dir, port)
	if err := run("pg_ctl", "-D", data, "-l", logFile, "-o", options, "-w", "start"); err != nil {
		detail, _ := os.ReadFile(logFile)
		t.Fatalf("%v\n%s", err, detail)
	}
	t.Cleanup(func() {
		if err := run("pg_ctl", "-D", data, "-m", "immediate", "-w", "stop"); err != nil {
			t.Error(err)
		}
	})
	return fmt.Sprintf("host=%s port=%d user=postgres dbname=postgres", dir, port)
}

func findBin(t *testing.T) string {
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
