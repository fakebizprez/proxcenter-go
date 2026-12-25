package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// process is a running copy of the program.
type process struct {
	*exec.Cmd
	url   string
	ended chan error
}

func start(t *testing.T, program, database, name string) *process {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_ = l.Close()
	p := &process{Cmd: exec.Command(program), url: "http://" + address, ended: make(chan error, 1)}
	p.Env = append(os.Environ(), "DATABASE_URL="+database, "PROXCENTER_LISTEN="+address, "PROXCENTER_SERVER_NAME="+name,
		"APP_SECRET=a-secret-for-this-test-only-0001", "NEXTAUTH_SECRET=a-secret-for-this-test-only-0001", "NEXTAUTH_URL="+"http://"+address)
	p.Stdout, p.Stderr = t.Output(), t.Output()
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { p.ended <- p.Wait() }()
	t.Cleanup(func() { _ = p.Process.Kill() })
	return p
}

// answers waits until the health of a server has a status.
func (p *process) answers(t *testing.T, status int) {
	t.Helper()
	last := ""
	for range 300 {
		res, err := http.Get(p.url + "/api/health")
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == status {
				return
			}
			last = res.Status
		} else {
			last = err.Error()
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s says %s, not %d", p.url, last, status)
}

func TestTwoServers(t *testing.T) {
	program := filepath.Join(t.TempDir(), "proxcenter")
	if out, err := exec.Command("go", "build", "-o", program, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	db := pgtest.Start(t).Create(t, "") // it makes its own tables
	one := start(t, program, pgtest.URL(db), "one")
	one.answers(t, http.StatusOK)
	two := start(t, program, pgtest.URL(db), "two")
	two.answers(t, http.StatusServiceUnavailable)
	check := func(p *process) error {
		c := exec.Command(program, "health")
		c.Env = p.Env
		return c.Run()
	}
	if err := errors.Join(check(one), check(two)); err != nil {
		t.Error("the health check fails: ", err)
	}
	if _, err := db.Exec(t.Context(), `UPDATE servers SET wanted = now() WHERE name = 'two'`); err != nil {
		t.Fatal(err)
	}
	two.answers(t, http.StatusOK)
	one.answers(t, http.StatusServiceUnavailable) // the same process, started anew
	select {
	case err := <-one.ended:
		t.Fatal("the first server has ended: ", err)
	default:
	}
	if err := two.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	one.answers(t, http.StatusOK)
	if d := time.Since(at); d > 20*time.Second {
		t.Errorf("it took %s after a normal end", d)
	}
	if err := <-two.ended; err != nil {
		t.Error("the second ended with ", err)
	}
	var names string
	if err := db.QueryRow(t.Context(), `SELECT string_agg(name, ',') FROM servers`).Scan(&names); err != nil || names != "one" {
		t.Error(names, err)
	}
	if err := one.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	if err := <-one.ended; err != nil {
		t.Error(fmt.Errorf("the first ended with %w", err))
	}
	if check(one) == nil {
		t.Error("a server that has ended is healthy")
	}
}
