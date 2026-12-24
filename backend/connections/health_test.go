package connections

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

func TestHolds(t *testing.T) {
	for _, c := range []struct {
		permissions object
		path, name  string
		want        bool
	}{
		{object{"/vms": object{"VM.Audit": 0.0}}, "/vms", "VM.Audit", true},
		{object{"/": object{"Sys.Audit": 1.0}}, "/nodes/pve1", "Sys.Audit", true},
		{object{"/": object{"Sys.Audit": 0.0}}, "/nodes", "Sys.Audit", false},
		{object{"/": object{"VM.Audit": 1.0}, "/vms": object{"VM.Console": 1.0}}, "/vms/100", "VM.Audit", false},
		{object{"/storage/local": object{"Datastore.Audit": 1.0}}, "/storage", "Datastore.Audit", false},
		{object{}, "/", "Sys.Audit", false},
	} {
		if got := holds(c.permissions, c.path, c.name); got != c.want {
			t.Errorf("holds(%v, %s, %s) = %v", c.permissions, c.path, c.name, got)
		}
	}
}

func TestGrantCommand(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		missing  []string
		separate *bool
		want     string
	}{
		{[]string{"VM.Console"}, &yes, "pveum aclmod /vms -user u@pve -role PVEAdmin ; pveum aclmod /vms -token 'u@pve!t' -role PVEAdmin"},
		{[]string{"VM.Console"}, nil, "pveum aclmod /vms -user u@pve -role PVEAdmin ; pveum aclmod /vms -token 'u@pve!t' -role PVEAdmin"},
		{[]string{"VM.Console"}, &no, "pveum aclmod /vms -user u@pve -role PVEAdmin"},
		{[]string{"Sys.PowerMgmt"}, &no, `pveum role add ProxCenter -privs "Sys.PowerMgmt" ; pveum aclmod /vms -user u@pve -role ProxCenter`},
	} {
		if got := grantCommand("/vms", "u@pve!t", c.missing, c.separate); got != c.want {
			t.Errorf("%v: %s", c.missing, got)
		}
	}
}

func TestCause(t *testing.T) {
	for _, c := range []struct {
		err        error
		kind, name string
	}{
		{&proxmox.ConnError{Class: proxmox.Unreachable, Message: "connect EHOSTUNREACH 10.0.0.1:8006"}, "", "EHOSTUNREACH"},
		{&proxmox.ConnError{Class: proxmox.ConnectTimeout, Message: "Connect Timeout Error"}, "timeout", "Connect Timeout Error"},
		{&proxmox.ConnError{Class: proxmox.Other, Message: "certificate has expired"}, "tls", "CERT_HAS_EXPIRED"},
		{context.DeadlineExceeded, "timeout", "context deadline exceeded"},
		{errors.New("other side closed"), "", "other side closed"},
	} {
		if kind, name := cause(c.err); kind != c.kind || name != c.name {
			t.Errorf("%v: got %q, %q", c.err, kind, name)
		}
	}
}

func TestGuardGivesUp(t *testing.T) {
	stop := make(chan struct{})
	defer close(stop)
	items := guard(t.Context(), "clock", 10*time.Millisecond, func(context.Context) []item { <-stop; return nil })
	if len(items) != 1 || items[0].Hint != "probe.timeout" || items[0].ID != "clock" || items[0].Status != "fail" {
		t.Errorf("got %+v", items)
	}
}

func TestExamineGivesUp(t *testing.T) {
	ctx, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	f := examine(ctx, finding{ID: "x"}, func(ctx context.Context, f *finding) error { return ctx.Err() })
	if f.Status != "error" || f.Message != "timed out after 10000ms" {
		t.Errorf("got %+v", f)
	}
}

func TestJudgeStorages(t *testing.T) {
	storage := func(name, status string, used float64) object {
		return object{"storage": name, "status": status, "disk": used, "maxdisk": 100.0}
	}
	for _, c := range []struct {
		storages        []object
		status, message string
		detail          string
	}{
		{[]object{storage("a", "available", 85)}, "ok", "All 1 storage(s) healthy.", ""},
		{[]object{storage("a", "available", 86), storage("b", "offline", 99)}, "warn", "Storage warnings detected.", "Inactive: b. High usage (>85%): a (86%). Total storages: 2."},
		{[]object{storage("a", "active", 96), storage("b", "active", 90)}, "error", "1 storage(s) critically full (>95%).", "Full: a (96%). Total storages: 2."},
	} {
		f := finding{Status: "ok"}
		judgeStorages(&f, c.storages)
		if f.Status != c.status || f.Message != c.message || f.Detail != c.detail {
			t.Errorf("got %+v, want %+v", f, c)
		}
	}
}

func TestJudgeDatastores(t *testing.T) {
	for _, c := range []struct {
		high, full, unread []string
		status, detail     string
	}{
		{nil, nil, nil, "ok", ""},
		{[]string{"a (90%)"}, nil, []string{"b"}, "warn", "High: a (90%). Status fetch failed for: b. Total: 3."},
		{nil, []string{"a (99%)"}, []string{"b"}, "error", "Full: a (99%). Total: 3. Status fetch failed for: b."},
		{nil, nil, []string{"b"}, "warn", "Status fetch failed for: b. Total: 3."},
	} {
		f := finding{Status: "ok"}
		judgeDatastores(&f, 3, c.high, c.full, c.unread)
		if f.Status != c.status || f.Detail != c.detail {
			t.Errorf("got %+v, want %+v", f, c)
		}
	}
}

func TestJudgeCeph(t *testing.T) {
	f := finding{Status: "ok"}
	judgeCeph(&f, object{"health": object{"status": "HEALTH_WARN", "checks": object{"OSD_DOWN": object{"summary": object{"message": "1 osds down"}}, "MON_CLOCK": object{}}}})
	if f.Status != "warn" || f.Detail != "MON_CLOCK; OSD_DOWN: 1 osds down" {
		t.Errorf("got %+v", f)
	}
}

func TestWithHost(t *testing.T) {
	for _, c := range [][3]string{
		{"https://pve1:8006", "10.0.0.2", "https://10.0.0.2:8006"},
		{"https://pve1", "fd00::2", "https://[fd00::2]"},
		{"https://pve1:8006/x/", "10.0.0.2", "https://10.0.0.2:8006/x"},
	} {
		if got := withHost(c[0], c[1]); got != c[2] {
			t.Errorf("withHost(%s, %s) = %s", c[0], c[1], got)
		}
	}
}

func TestReachable(t *testing.T) {
	var f finding
	if err := reachable("")(t.Context(), &f); err != nil || f.Status != "skip" {
		t.Errorf("no address: %+v, %v", f, err)
	}
	if err := reachable("https://127.0.0.1:1")(t.Context(), &f); err == nil || err.Error() != "connect ECONNREFUSED 127.0.0.1:1" {
		t.Errorf("closed port: %v", err)
	}
}

func TestRefusedKeysAreNotFailedLogins(t *testing.T) {
	message := "SSH host key of 10.0.0.1:22 is not confirmed"
	if !keyRefusal.MatchString(message) {
		t.Error(message)
	}
	if !slices.IsSortedFunc(gates, func(a, b struct {
		feature      string
		major, minor int
	}) int {
		return (b.major*100 + b.minor) - (a.major*100 + a.minor)
	}) {
		t.Error("the newest feature must come first")
	}
}
