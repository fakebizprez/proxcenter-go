package ceph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

func decoded(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestMayAsk(t *testing.T) {
	for address, want := range map[string]bool{
		"10.0.0.1": true, "192.168.1.5": true, "fd00::1": true, "::ffff:10.0.0.1": true,
		"127.0.0.1": false, "0.0.0.0": false, "0.1.2.3": false, "169.254.169.254": false, "224.0.0.1": false, "255.255.255.255": false,
		"::1": false, "::": false, "fe80::1": false, "fe80::1%eth0": false, "ff02::1": false, "::ffff:127.0.0.1": false, "::ffff:169.254.1.1": false,
		"": false, "localhost": false, "10.0.0.1:80": false, "10.0.0.1/24": false,
	} {
		if mayAsk(address) != want {
			t.Errorf("mayAsk(%q) = %v", address, !want)
		}
	}
}

func TestExporter(t *testing.T) {
	answers := map[string]http.HandlerFunc{
		"": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, "ceph_osd_op_r{ceph_daemon=\"osd.1\"} 5\n")
		},
		"invalid": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/metrics2", http.StatusFound) },
	}
	for want, answer := range answers {
		server := httptest.NewServer(answer)
		u, _ := url.Parse(server.URL)
		port, _ := strconv.Atoi(u.Port())
		if _, reason := newExporters().read(context.Background(), u.Hostname(), port); reason != want {
			t.Errorf("got %q, want %q", reason, want)
		}
		server.Close()
		if _, reason := newExporters().read(context.Background(), u.Hostname(), port); reason != "refused" {
			t.Errorf("a closed port gives %q", reason)
		}
	}
}

func TestParseCounters(t *testing.T) {
	line := func(name, id, value string) string { return name + `{ceph_daemon="osd.` + id + `"} ` + value + "\n" }
	full := line("ceph_osd_op_r", "3", "1") + line("ceph_osd_op_w", "3", "2") + line("ceph_osd_op_r_out_bytes", "3", "3e2") + line("ceph_osd_op_w_in_bytes", "3", "4 1765670400")
	got := parseCounters(full + line("ceph_osd_op_r", "4", "1") + "ceph_osd_op_r 5\n" + line("ceph_osd_op_w", "3", "+Inf") + "ceph_osd_op_r{x")
	if len(got) != 1 || got[3] != (counter{1, 2, 300, 4}) {
		t.Errorf("got %v", got)
	}
}

// Destroying an OSD depends on what the tree says about it.
func TestHostedBy(t *testing.T) {
	tree := decoded(t, `{"flags": "NOOUT, sortbitwise", "root": {"children": [{"type": "root", "children": [
		{"type": "host", "name": "pve10", "children": [{"id": 7, "type": "osd", "status": "up", "in": 1}]},
		{"type": "host", "name": "PVE1.lab.test", "children": [
			{"id": 2, "type": "osd", "status": "down", "in": 0}, {"id": "1", "name": "osd.1", "status": "UP", "in": "1"}, {"id": 2, "type": "osd", "status": "up"},
			{"name": "osd.5"}, {"id": -4, "type": "osd"}, {"id": 1.5, "type": "osd"}]},
		{"type": "host", "name": "pve1", "children": [{"id": 9, "type": "osd"}]}]}]}}`)
	got := hostedBy(tree, "pve1")
	want := []osd{{1, "up", true}, {2, "down", false}, {5, "unknown", false}}
	if got.host != "PVE1.lab.test" || !slices.Equal(got.osds, want) || !slices.Equal(got.flags, []string{"noout", "sortbitwise"}) {
		t.Errorf("got %+v", got)
	}
	if other := hostedBy(tree, "pve"); other.host != "" || len(other.osds) != 0 {
		t.Errorf("a node with no host in the tree gets %+v", other)
	}
}

func TestNodeOf(t *testing.T) {
	nodes := []string{"pve1", "pve2", "pve2.lab"}
	for host, want := range map[string]string{"pve1": "pve1", "PVE1.lab": "pve1", "pve2": "pve2", "PVE2": "", "pve": "", "": ""} {
		if got := nodeOf(host, nodes); got != want {
			t.Errorf("nodeOf(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestOrderOf(t *testing.T) {
	online := []string{"pve10", "pve2", "pve1"}
	for _, c := range []struct {
		online []string
		first  string
		able   Row
		want   string
	}{
		{online, "", Row{"pve10": nil, "pve2": nil, "pve5": nil}, "pve2 pve10"}, {online, "", nil, "pve1"}, {online, "", Row{"pve5": nil}, "pve1"}, {nil, "pve9", nil, "pve9"}, {nil, "", nil, ""},
	} {
		if got := strings.Join(orderOf(c.online, c.first, c.able), " "); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

func TestAsk(t *testing.T) {
	order := Order([]string{"b", "a"}, "", Row{"node": Row{"b": nil}})
	if !slices.Equal(order, []string{"b"}) || !slices.Equal(Order([]string{"b", "a"}, "", nil), []string{"a"}) {
		t.Errorf("asks %v", order)
	}
	silent := errors.New("PVE 500: Could not connect to ceph cluster despite configured monitors")
	if !NoMonitor(errors.New("binary not installed: /usr/bin/ceph-mon")) || NoMonitor(nil) || NoMonitor(errors.New("timeout")) {
		t.Error("does not know a node without a monitor")
	}
	for _, tt := range []struct {
		fails error
		none  bool
	}{{nil, false}, {errors.New("binary not installed: /usr/bin/ceph-mon"), true}, {silent, NoMonitor(silent)}} {
		node, value, none, err := Ask([]string{"a"}, func(node string) (string, error) { return "of " + node, tt.fails })
		if none != tt.none || err != tt.fails || err == nil && (node != "a" || value != "of a") {
			t.Errorf("%v: got %q, %q, %t, %v", tt.fails, node, value, none, err)
		}
	}
}

// What a request holds must not get into a command without a check.
func TestOSDArgs(t *testing.T) {
	for _, o := range []loose.Object{
		{"dev": "/dev/sdb; reboot"}, {"dev": "/dev/$(x)"}, {"dev": "/dev/sdb\n"}, {"dev": "/dev/.."}, {"dev": "-x"}, {"dev": []any{"/dev/sdb"}},
		{"dev": "/dev/sdb", "dbDev": "/dev/sdc'"}, {"dev": "/dev/sdb", "dbDev": "/dev/sdc", "dbSizeGiB": "1;x"}, {"dev": "/dev/sdb", "walDev": true},
		{"dev": "/dev/sdb", "deviceClass": "a b"}, {"dev": "/dev/sdb", "deviceClass": 5.0},
	} {
		if args, _, err := osdArgs(o); err == nil {
			t.Errorf("%v gives %q", o, args)
		}
	}
	args, device, err := osdArgs(loose.Object{"dev": "/dev/sdb", "walDev": "/dev/nvme0n1", "walSizeGiB": 4.0, "encrypted": true})
	if want := "/usr/bin/pveceph osd create /dev/sdb --wal_dev /dev/nvme0n1 --wal_dev_size 4 --encrypted 1"; err != nil || device != "/dev/sdb" || strings.Join(args, " ") != want {
		t.Errorf("got %q, %v", args, err)
	}
}

func TestTagOf(t *testing.T) {
	for subject, want := range map[string]string{"sdb": "x-sdb", "disk/by-id/ata_A.B": "x-disk-by-id-ata-a-b", "/dev/": "x-dev", strings.Repeat("a", 90): "x-" + strings.Repeat("a", 62)} {
		if got := tagOf("x", subject); got != want {
			t.Errorf("tagOf(%q) = %q", subject, got)
		}
	}
}

func TestLog(t *testing.T) {
	const log = "one\n\ntwo\nPXC_EXIT:0255\n"
	if code, ok := exitIn(log); !ok || code != "255" {
		t.Errorf("got %q, %v", code, ok)
	}
	if code, ok := exitIn("PXC_EXIT:0"); !ok || code != "0" {
		t.Errorf("got %q, %v", code, ok)
	}
	if _, ok := exitIn("PXC_EXIT:"); ok {
		t.Error("a line that is not complete counts as the end")
	}
	if got := lastLines(log, 1); got != "two" {
		t.Errorf("got %q", got)
	}
}

func TestParseVerdict(t *testing.T) {
	for output, known := range map[string]bool{"": false, "{": false, "}{": false, "{}": false, `{"ok_to_stop":"true"}`: false, `noise {"ok_to_stop":true} more`: true} {
		if v, ok := parseVerdict(output); ok != known || v.OK != known {
			t.Errorf("%q gives %+v, %v", output, v, ok)
		}
	}
	v, _ := parseVerdict(`{"ok_to_stop":false,"osds":["0",1,"a"],"num_ok_pgs":"3","num_not_ok_pgs":12}`)
	if v.OK || !slices.Equal(v.OSDs, []int{0, 1}) || v.Fine != 3 || v.Affected != 12 {
		t.Errorf("got %+v", v)
	}
}

func TestSize(t *testing.T) {
	for n, want := range map[float64]string{0: "0 B", 1: "1 B", 1023: "1023 B", 1152: "1.13 KiB", 1536: "1.5 KiB", 1072: "1.05 KiB", 5 << 30: "5 GiB", 1 << 60: "1024 PiB"} {
		if got := size(n, ""); got != want {
			t.Errorf("size(%v) = %q, want %q", n, got, want)
		}
	}
}

func TestStartFields(t *testing.T) {
	for _, o := range []loose.Object{
		{"node": "pve1/x"}, {"node": "pve1", "network": "10.0.0.0"}, {"node": "pve1", "network": "fe80::1%x/64"},
		{"node": "pve1", "network": "10.0.0.0/24", "clusterNetwork": nil, "size": 3.0, "minSize": 2.0},
		{"node": "pve1", "network": "10.0.0.0/24", "size": 1.0, "minSize": 1.0, "allowSingleCopy": "yes"},
	} {
		if _, form, err := startFields(o); err == nil {
			t.Errorf("%v gives %v", o, form)
		}
	}
}

func TestNetworksIn(t *testing.T) {
	got := networksIn(decoded(t, `[{"cidr": "192.168.1.5/24", "iface": "b"}, {"cidr": "10.0.0.5/8", "iface": "a"}, {"cidr": "10.9.0.1/8"}, {"cidr": "fd00::1/64"}, {"cidr": "10.0.0.1"}, null]`))
	if len(got) != 2 || got[0]["network"] != "10.0.0.0/8" || got[0]["address"] != "10.0.0.5" || got[1]["network"] != "192.168.1.0/24" {
		t.Errorf("got %v", got)
	}
}
