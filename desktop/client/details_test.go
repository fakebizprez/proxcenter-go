package client

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// signedIn returns a client on a server with one cluster, and its id.
func signedIn(t *testing.T) (*Client, *servertest.Cluster, string) {
	t.Helper()
	pve := servertest.NewCluster(t)
	c, ctx := trusted(t, servertest.Start(t)), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	a, err := Send[data[struct{ ID string }]](ctx, c, http.MethodPost, "/api/v1/connections", pve.Connection())
	if err != nil {
		t.Fatal(err)
	}
	return c, pve, a.Data.ID
}

func TestDetails(t *testing.T) {
	c, pve, id := signedIn(t)
	ctx, web := t.Context(), Ref{id, "qemu", "pve1", 100}
	if v, err := c.Config(ctx, web); err != nil || v["name"] != "web" {
		t.Errorf("configuration %v %v", v, err)
	}
	if v, err := c.Snapshots(ctx, web); err != nil || len(v) != 1 || v[0].Name != "before" || !bool(v[0].Memory) || v[0].Taken != 1766000000 {
		t.Errorf("snapshots %+v %v", v, err)
	}
	if v, err := c.GuestTasks(ctx, web); err != nil || len(v) != 1 || v[0].Status != "success" || v[0].Duration == "" {
		t.Errorf("tasks %+v %v", v, err)
	}
	if v, missing, err := c.Storages(ctx); err != nil || len(v) != 1 || v[0].Name != "local" || len(missing) > 0 {
		t.Errorf("storages %+v %v %v", v, missing, err)
	}
	if v, missing, err := c.Backups(ctx, web); err != nil || len(missing) > 0 || len(v) != 1 || v[0].Place() != "local on pve1" || v[0].Time != 1766002400 || !v[0].Protected || v[0].Comment != "weekly" {
		t.Errorf("backups %+v %v %v", v, missing, err)
	}
	running, err := c.Running(ctx)
	if err != nil || len(running) != 1 || running[0].Label != "Start VM" || running[0].Entity != "100" || running[0].Start.Unix() != 1766000000 {
		t.Fatalf("running %+v %v", running, err)
	}
	if v, err := c.Task(ctx, id, "pve1", running[0].ID); err != nil || v == nil || v.Exit != "OK" || len(v.Log) != 1 || v.Log[0].Text != "TASK OK" {
		t.Errorf("task %+v %v", v, err)
	}

	pve.Calls()
	for _, err := range []error{c.TakeSnapshot(ctx, web, "now", "", true), c.RollBack(ctx, web, "before"), c.DeleteSnapshot(ctx, web, "before"), c.Power(ctx, web, Shutdown), c.BackUp(ctx, web, "local")} {
		if err != nil {
			t.Error(err)
		}
	}
	calls := strings.Join(pve.Calls(), "\n")
	for _, want := range []string{"/qemu/100/snapshot", "/snapshot/before/rollback", "DELETE", "/status/shutdown", "/nodes/pve1/vzdump"} {
		if !strings.Contains(calls, want) {
			t.Errorf("%s was not asked for:\n%s", want, calls)
		}
	}
}

func TestWatch(t *testing.T) {
	c, _, id := signedIn(t)
	ctx := t.Context()
	if v, err := c.History(ctx); err != nil || len(v) == 0 || v[0].Cluster != id || v[0].Name != "web" || v[0].Who() != "root@pam" || v[0].Time.Unix() != 1766000000 {
		t.Errorf("history %+v %v", v, err)
	}
	if _, err := Send[any](ctx, c, http.MethodPost, "/api/v1/alerts", map[string]any{"severity": "warn", "message": "hot", "source": "lab"}); err != nil {
		t.Fatal(err)
	}
	v, err := c.Alerts(ctx, Active)
	if err != nil || len(v) != 1 || v[0].Message != "hot" || v[0].Times != 1 || v[0].Last.IsZero() {
		t.Fatalf("alerts %+v %v", v, err)
	}
	if err := c.MarkAlert(ctx, v[0].ID, Resolve); err != nil {
		t.Error(err)
	}
	if v, err := c.Alerts(ctx, Active); err != nil || len(v) != 0 {
		t.Errorf("open after it was resolved: %+v %v", v, err)
	}
	if v, err := c.Alerts(ctx, ""); err != nil || len(v) != 1 || v[0].Status != Resolved {
		t.Errorf("all %+v %v", v, err)
	}
	all, total, err := c.Audit(ctx, "", 2, 1)
	if err != nil || len(all) != 2 || total < 4 {
		t.Errorf("audit log %+v %d %v", all, total, err)
	}
	if v, n, err := c.Audit(ctx, "login", 10, 0); err != nil || len(v) != 1 || n != 1 || v[0].Email != "ada@example.test" {
		t.Errorf("sign-ins %+v %d %v", v, n, err)
	}
}

func TestShell(t *testing.T) {
	c, pve, id := signedIn(t)
	pve.Play = func(ctx context.Context, conn *websocket.Conn) {
		if _, login, err := conn.Read(ctx); err != nil || !strings.HasPrefix(string(login), "root@pam!harness:PVEVNC:") {
			return
		}
		_ = conn.Write(ctx, websocket.MessageText, []byte("OK"))
		for range 2 {
			_, got, err := conn.Read(ctx)
			if err != nil {
				return
			}
			_ = conn.Write(ctx, websocket.MessageBinary, fmt.Appendf(nil, "[%s]", got))
		}
		_ = conn.Close(websocket.StatusNormalClosure, "")
	}
	s, err := c.OpenShell(t.Context(), id, "pve1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Resize(80, 24); err != nil {
		t.Error(err)
	}
	if _, err := s.Write([]byte("é\r")); err != nil {
		t.Error(err)
	}
	said, err := io.ReadAll(s)
	if err != nil || string(said) != "[1:80:24:][0:3:é\r]" {
		t.Errorf("the shell said %q %v", said, err)
	}
	_ = s.Close()
}

func TestScreen(t *testing.T) {
	c, pve, id := signedIn(t)
	pve.Play = func(ctx context.Context, conn *websocket.Conn) {
		_ = conn.Write(ctx, websocket.MessageBinary, []byte("RFB 003.008\n"))
		_, _, _ = conn.Read(ctx)
	}
	s, err := c.OpenScreen(t.Context(), Ref{id, "qemu", "pve1", 100})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	hello := make([]byte, 12)
	if _, err := io.ReadFull(s, hello); err != nil || string(hello) != "RFB 003.008\n" || s.Password == "" {
		t.Errorf("%q %v", hello, err)
	}
}
