package clusters

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func parse[T any](t *testing.T, s string) (v T) {
	t.Helper()
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestReadSpan(t *testing.T) {
	const now, day = 1_800_000_000, 86400
	for _, c := range []struct {
		archive  string
		from, to any
		want     span
	}{
		{"week", nil, nil, span{archive: "week"}},
		{"decade", nil, nil, span{archive: "hour"}},
		{"week", 10.0, 5.0, span{archive: "week"}},
		{"", "1799999000", "1799999500", span{archive: "hour", custom: true, from: now - 1000, to: now - 500}},
		{"", now - 3600.0, now + 100.0, span{archive: "day", custom: true, from: now - 3600, to: now}}, // the oldest point is one step inside
		{"", now - 2.0*day, now - 1.0*day, span{archive: "week", custom: true, from: now - 2*day, to: now - day}},
		{"", 1.0, now * 1.0, span{archive: "year", custom: true, from: now - 360*day, to: now, truncated: true}},
	} {
		if got := readSpan(c.archive, c.from, c.to, now); got != c.want {
			t.Errorf("readSpan(%q, %v, %v) = %+v, want %+v", c.archive, c.from, c.to, got, c.want)
		}
	}
}

func TestCut(t *testing.T) {
	points := parse[any](t, `[{"time": 100}, {"time": 160}, {}, {"time": 220}, {"time": 280}]`)
	got, meta := span{archive: "hour", custom: true, from: 150, to: 230}.cut(points)
	if len(got.([]row)) != 2 || meta["stepSeconds"] != 60.0 || meta["points"] != 2 {
		t.Errorf("got %v, %v", got, meta)
	}
	if _, meta := (span{archive: "year", custom: true, from: 1, to: 2}).cut(nil); meta["stepSeconds"] != 21600.0 {
		t.Errorf("without points: %v", meta)
	}
}

func TestReadGraphPath(t *testing.T) {
	for path, ok := range map[string]bool{
		"/nodes/pve1": true, "/nodes/pve1/qemu/100": true, "/nodes/pve1/storage/local": true,
		"/access/users": false, "/nodes/..": false, "/nodes/pve1/qemu": false, "/nodes/pve1?x=1": false,
	} {
		if _, got := readGraphPath(path); got != ok {
			t.Errorf("readGraphPath(%s) = %v", path, got)
		}
	}
}

func TestIsPool(t *testing.T) {
	for name, want := range map[string]bool{"web": true, "a/b/c": true, "a/b/c/d": false, "1a": false, "a/..": false, "": false, "a/": false} {
		if isPool(name) != want {
			t.Errorf("isPool(%q) = %v", name, !want)
		}
	}
}

func TestReason(t *testing.T) {
	err := &proxmox.StatusError{Status: 400, Message: `PVE 400 /storage: {"message": "Parameter verification failed.", "errors": {"b": "no", "a": "bad"}}`}
	if got := reason(err, "; "); got != "Parameter verification failed. no; bad" {
		t.Error(got)
	}
	if got := reasonByField(err); got != "Parameter verification failed. b: no a: bad" {
		t.Error(got)
	}
	for _, raw := range []string{"PVE 500 /pools: not json", "other side closed", `PVE 500 /pools: {"data": null}`} {
		if got := reason(errors.New(raw), " "); got != raw {
			t.Error(got)
		}
	}
}

func TestDisks(t *testing.T) {
	config := row{"scsi0": "local:vm-100-disk-0,size=32G", "ide2": "local:iso/x.iso,media=cdrom,size=1G", "efidisk0": "local:x,size=528K", "name": "size=5G"}
	if got := diskSum(config, "qemu"); got < 32<<30 {
		t.Error(got)
	}
	if got := diskSum(row{"rootfs": "local:x,size=8G", "mp0": "local:y,size=1.5T,mp=/x", "scsi0": "z,size=1G"}, "lxc"); got != 8<<30+1.5*(1<<40) {
		t.Error(got)
	}
	for drive, want := range map[string]float64{"a,size=10": 10, "a,size=2k": 2048, "a": 0, "a,size=x": 0} {
		if got := driveSize(drive); got != want {
			t.Errorf("driveSize(%s) = %v", drive, got)
		}
	}
}

func TestTagRules(t *testing.T) {
	options := row{"user-tag-access": "user-allow=existing,user-allow-list=Prod;Dev", "registered-tags": "Prod"}
	rules, used := readTagRules(options), tenant.NewSet("web")
	if got := sorted(rules.allowed(false, used)); !slices.Equal(got, []string{"dev", "web"}) {
		t.Error(got)
	}
	if got := sorted(rules.allowed(true, used)); !slices.Equal(got, []string{"dev", "prod", "web"}) {
		t.Error(got)
	}
	rules.mode = "none"
	if got := rules.allowed(false, used); len(got) != 0 {
		t.Error(got)
	}
}

func TestBridges(t *testing.T) {
	ifaces := parse[[]row](t, `[{"iface": "eno1.20", "type": "vlan"}, {"iface": "vmbr0", "type": "bridge", "bridge_ports": "eno1.20"}, {"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2"},
		{"iface": "vmbr2", "type": "bridge", "bridge_ports": "none"}, {"iface": "vmbr3", "type": "bridge"}, {"iface": "vmbr3.5", "type": "vlan", "address": "10.0.0.1"}]`)
	if got := bridgeVLANs(ifaces); !reflect.DeepEqual(got, map[string]int{"vmbr0": 20}) {
		t.Error(got)
	}
	for name, want := range map[string]bool{"vmbr1": false, "vmbr2": true, "vmbr3": false} {
		at := slices.IndexFunc(ifaces, func(r row) bool { return r["iface"] == name })
		if isolated(ifaces[at], ifaces) != want {
			t.Errorf("isolated(%s) = %v", name, !want)
		}
	}
	for s, want := range map[string]bool{"10": true, "10-20": true, "20-10": false, "0": false, "4095": false, "x": false} {
		if isVLANRange(s) != want {
			t.Errorf("isVLANRange(%s) = %v", s, !want)
		}
	}
}

func TestReadSettings(t *testing.T) {
	refusal := func(err error) string {
		var r *api.Refusal
		if !errors.As(err, &r) {
			t.Fatalf("got %v", err)
		}
		return text(r.Body.(row)["error"])
	}
	change := parse[loose.Object](t, `{"fields": {"monhost": "", "keyring": "", "pool": "p", "krbd": false}, "content": ["images"], "shared": true, "bwlimit": {"move": 1.5}}`)
	got, err := readSettings("rbd", change, true)
	if err != nil {
		t.Fatal(err)
	}
	if s := got.form.Encode(); s != "pool=p&krbd=0&content=images&bwlimit=move%3D1536" {
		t.Error(s)
	}
	if !slices.Equal(got.clears, []string{"nodes", "disable"}) { // an empty secret stays, and so does what is required
		t.Error(got.clears)
	}
	for body, want := range map[string]string{
		`{"storage": "a1", "fields": {"path": "/x"}, "content": "iso"}`:                 "Content type not allowed for this storage",
		`{"storage": "a1", "fields": {"path": "/x"}, "content": ["iso"], "nodes": "x"}`: "Invalid node name",
		`{"storage": "a1", "content": ["iso"]}`:                                         "path is required",
	} {
		if _, err := readSettings("dir", parse[loose.Object](t, body), false); refusal(err) != want {
			t.Errorf("%s: %v", body, err)
		}
	}
	form := parse[loose.Object](t, `{"storage": "k1", "fields": {"monhost": "m", "pool": "p", "username": "u", "keyring": "secret\nkey"}, "content": ["images"]}`)
	if got, err = readSettings("rbd", form, false); err != nil || got.get("keyring") != "secret\nkey" {
		t.Fatal(got, err)
	}
	if shown := got.shown(); shown["keyring"] != nil || shown["pool"] != "p" {
		t.Errorf("the audit log would show %v", shown)
	}
}

func TestSecretsLeaveMessages(t *testing.T) {
	err := &proxmox.StatusError{Status: 500, Message: `PVE 500 /storage: {"message": "mount -o password=hunter2 failed"}`}
	status, message := failed(err, loose.Object{"fields": row{"password": "hunter2"}})
	if status != http.StatusInternalServerError || message != "mount -o password=*** failed" {
		t.Error(status, message)
	}
}

func TestDiskFormats(t *testing.T) {
	for _, c := range []struct {
		config string
		usual  string
		many   int
	}{
		{`{"type": "dir", "format": "qcow2"}`, "qcow2", 3}, {`{"type": "nfs", "format": "subvol"}`, "raw", 3}, {`{"type": "lvm", "snapshot-as-volume-chain": 1}`, "qcow2", 2}, {`{"type": "lvm"}`, "raw", 1}, {`{"type": "rbd"}`, "raw", 1},
	} {
		if formats, usual := diskFormats(parse[row](t, c.config)); usual != c.usual || len(formats) != c.many {
			t.Errorf("%s: %v, %s", c.config, formats, usual)
		}
	}
}

func TestTokenFor(t *testing.T) {
	a, b := tokenFor("c1", "Prod Cluster (Paris, Lyon)", "Main_Store"), tokenFor("c2", "Prod Cluster (Paris, Lyon)", "Main_Store")
	if !strings.HasPrefix(a, "pxc-prod-cluster-par-main-store-") || a == b {
		t.Error(a, b)
	}
	if got := tokenFor("c1", "", "x"); strings.Count(got, "-") != 2 {
		t.Error(got)
	}
}

func TestHostPort(t *testing.T) {
	for address, want := range map[string]struct {
		host string
		port int
	}{"https://pbs.example:8443/": {"pbs.example", 8443}, "https://pbs.example": {"pbs.example", 8007}, "http://10.0.0.1:x/y": {"10.0.0.1:x", 8007}} {
		if host, port := hostPort(address); host != want.host || port != want.port {
			t.Errorf("hostPort(%s) = %s, %d", address, host, port)
		}
	}
}

func TestBackupNode(t *testing.T) {
	resources := parse[[]row](t, `[{"type": "storage", "storage": "s", "node": "a", "status": "available"}, {"type": "storage", "storage": "s", "node": "b", "status": "available"}, {"type": "node", "node": "b", "status": "online"}, {"type": "node", "node": "c", "status": "online"}]`)
	for _, c := range []struct {
		storage string
		allowed tenant.Set
		want    string
	}{{"s", nil, "b"}, {"s", tenant.NewSet("a", "c"), "a"}, {"other", nil, "b"}, {"s", tenant.NewSet("z"), ""}} {
		if got := backupNode(resources, c.storage, c.allowed); got != c.want {
			t.Errorf("%s on %v: got %q", c.storage, c.allowed, got)
		}
	}
}

func TestFileName(t *testing.T) {
	for entry, want := range map[string]string{
		`{"text": "a b"}`: "a b", `{"filepath": "L2V0Yy9ob3N0cw=="}`: "etc/hosts", `{"filepath": "L2V0Yy9ob3N0cw"}`: "etc/hosts",
		`{"filepath": "etc"}`: "etc", `{"filepath": "/etc/x.conf"}`: "/etc/x.conf", `{"filename": "f"}`: "f", `{}`: "",
	} {
		if got := fileName(parse[row](t, entry)); got != want {
			t.Errorf("%s: got %q", entry, got)
		}
	}
}

func TestLocalTime(t *testing.T) {
	at := func(month time.Month, day, hour int) time.Time {
		return time.Date(2026, month, day, hour, 4, 3, 0, time.Local)
	}
	// What Node 24 answers.
	for _, c := range []struct{ locale, morning, noon, midnight string }{
		{"en", "1/5/2026, 9:04:03 AM", "11/15/2026, 12:04:03 PM", "1/16/2026, 12:04:03 AM"},
		{"fr", "05/01/2026 09:04:03", "15/11/2026 12:04:03", "16/01/2026 00:04:03"},
		{"de", "5.1.2026, 09:04:03", "15.11.2026, 12:04:03", "16.1.2026, 00:04:03"},
		{"es", "5/1/2026, 9:04:03", "15/11/2026, 12:04:03", "16/1/2026, 0:04:03"},
		{"zh-CN", "2026/1/5 09:04:03", "2026/11/15 12:04:03", "2026/1/16 00:04:03"},
		{"zh-TW", "2026/1/5 上午9:04:03", "2026/11/15 下午12:04:03", "2026/1/16 上午12:04:03"},
		{"ko", "2026. 1. 5. 오전 9:04:03", "2026. 11. 15. 오후 12:04:03", "2026. 1. 16. 오전 12:04:03"},
	} {
		got := [3]string{localTime(at(1, 5, 9), c.locale), localTime(at(11, 15, 12), c.locale), localTime(at(1, 16, 0), c.locale)}
		if got != [3]string{c.morning, c.noon, c.midnight} {
			t.Errorf("%s: %q", c.locale, got)
		}
	}
}

func TestPlainText(t *testing.T) {
	for content, want := range map[string]bool{"a\x00b": false, strings.Repeat("a line\n", 50): true, strings.Repeat("\x01\x02a", 50): false, "\x01\x02": true} {
		if _, ok := plainText([]byte(content), false); ok != want {
			t.Errorf("%.10q: %v", content, ok)
		}
	}
	if got, ok := plainText([]byte("caf\xc3"), true); !ok || got != "caf" {
		t.Errorf("half a letter: %q", got)
	}
}

func TestFormatBytes(t *testing.T) {
	for n, want := range map[float64]string{0: "0 B", 1536: "1.5 KiB", 1500000: "1.43 MiB", 1 << 60: "1024 PiB", -1: "NaN undefined", 0.5: "0.5 B"} {
		if got := formatBytes(n); got != want {
			t.Errorf("formatBytes(%v) = %s", n, got)
		}
	}
}

func TestOwnErrorsStayOutOfAnswers(t *testing.T) {
	if status, message := failed(errors.New(`ERROR: relation "Connection" does not exist (SQLSTATE 42P01)`), nil); status != http.StatusInternalServerError || message != "Server error" {
		t.Error(status, message)
	}
	for _, err := range []error{proxmox.ErrNotFound, &proxmox.ConnError{Message: "other side closed"}, api.Refuse(http.StatusConflict, "in use")} {
		if message := problem(err); message == "Server error" {
			t.Errorf("%v is hidden", err)
		}
	}
}

// A change that has begun is finished, and so is what cleans up after it.
func TestAChangeOutlivesItsCaller(t *testing.T) {
	c := apitest.Call(t, apitest.New(t), "", "id", "c1")
	ctx, leave := context.WithCancel(t.Context())
	c.R = c.R.WithContext(ctx)
	k, err := toChange(c)
	leave()
	if !errors.Is(err, proxmox.ErrNotFound) {
		t.Fatal(err)
	}
	if k.ctx.Err() != nil {
		t.Error(k.ctx.Err())
	}
	if _, err := k.PVE("c1"); !errors.Is(err, proxmox.ErrNotFound) {
		t.Errorf("another connection cannot be loaded: %v", err)
	}
}
