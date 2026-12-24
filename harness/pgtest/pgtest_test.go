package pgtest

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestDatabasesAreSeparate(t *testing.T) {
	a, b := New(t), New(t)
	if _, err := a.Exec(context.Background(), `INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ('k', 'default', '1', now())`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := b.QueryRow(context.Background(), `SELECT count(*) FROM settings WHERE key = 'k'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the second database has %d rows of the first (%v)", n, err)
	}
	if a.Config().ConnConfig.Port != b.Config().ConnConfig.Port {
		t.Error("two servers run in one process")
	}
}

// A test that panics must not leave its server running.
func TestServerEndsWithTheProcess(t *testing.T) {
	if file := os.Getenv("PGTEST_DIES"); file != "" {
		pool := New(t)
		var dir string
		if err := pool.QueryRow(context.Background(), "SHOW data_directory").Scan(&dir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(dir), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Exit(3)
	}
	if os.Getenv("PROXCENTER_TEST_DATABASE_URL") != "" {
		t.Skip("the server is not ours")
	}
	file := t.TempDir() + "/dir"
	cmd := exec.Command(os.Args[0], "-test.run", "^TestServerEndsWithTheProcess$")
	cmd.Env = append(os.Environ(), "PGTEST_DIES="+file)
	_ = cmd.Run()
	dir, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(dir), "pxcpg") {
		t.Fatalf("%s, %v", dir, err)
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, err := os.Stat(string(dir)); os.IsNotExist(err) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s is still there", dir)
		}
	}
}
