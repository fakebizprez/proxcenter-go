package tasks

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

func lines(texts ...string) []logLine {
	out := make([]logLine, len(texts))
	for i, s := range texts {
		out[i] = logLine{int64(i + 1), s}
	}
	return out
}

func TestFailureReason(t *testing.T) {
	for want, log := range map[string][]string{
		"no space left":                {"2026-09-21 10:00:00 ERROR: no space left", "TASK ERROR: migration aborted"},
		"cannot reach pve2":            {"ERROR: migration aborted (duration 00:00:02): cannot reach pve2", "aborting phase 1 - cleanup"},
		"command failed":               {"command failed", "WARNING: it failed", "0 errors", "error at 12.5 %", "TASK ERROR: job errors"},
		"job errors":                   {"nothing", "TASK ERROR: job errors", ""},
		"":                             {"TASK OK", "transferred with errors"},
		strings.Repeat("é", 299) + "…": {"TASK ERROR: " + strings.Repeat("é", 301)},
	} {
		if got := failureReason(lines(log...)); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestMigrationProgress(t *testing.T) {
	for _, tt := range []struct {
		name string
		log  []string
		want progress
	}{
		{"off, over zfs", []string{"starting remote migration", "incremental send of tank/base-9-disk-1@a estimated size is 100M", "10:00:01 50M tank/base-9-disk-1@a"}, progress{47.5, "Transfer: 50 MiB / 100 MiB", "", ""}},
		{"size unknown", []string{"volume 'dir:subvol-9-disk-0' is 'dir:subvol-8-disk-0' on the target"}, progress{95, "Transfer: 1 B / 1 B", "", ""}},
		{"nothing known yet", []string{"starting migration"}, progress{0, "Storage migration...", "", ""}},
		{"drive with a name", []string{"drive-scsi0: transferred 1 GiB of 2 GiB (50%)", "drive-scsi0 : 2 GiB, ready"}, progress{95, "Transfer: 2 GiB / 2 GiB", "", ""}},
		{"cleaning", []string{"scsi0: transferred 1 MiB of 2 MiB (50%) in 1s", "stopping NBD storage migration server"}, progress{95, "Cleaning up...", "1.0 MiB/s", "1s"}},
		{"synchronized", []string{"all 'mirror' jobs are ready"}, progress{0, "Disks synchronized", "", ""}},
		{"switching", []string{"switching mirror jobs to actively synced mode"}, progress{0, "Active sync...", "", ""}},
	} {
		if got := migrationProgress(lines(tt.log...)); got != tt.want {
			t.Errorf("%s: got %+v, want %+v", tt.name, got, tt.want)
		}
	}
}

func TestMoveProgress(t *testing.T) {
	if got := moveProgress(lines("transferred 2 GiB of 8 GiB (25%)"), 64).progress(); got != (progress{25, "Transfer: 2 GiB / 8 GiB", "32.0 MiB/s", "3m 12s"}) {
		t.Errorf("without a time: %+v", got)
	}
	if got := moveProgress(lines("transferred 2 GiB of 2 GiB (100%) in 1h 0m 2s"), 0); *got.Left != 0 || *got.Speed != 2*(1<<30)/3602.0 {
		t.Errorf("at the end: %+v", got)
	}
	if got := moveProgress(lines("transferred 2 sheep of 8 sheep (25%)"), 9); got.Percent != 25 || got.Sent != nil {
		t.Errorf("odd units: %+v", got)
	}
	if got := moveProgress(lines("copy", "50%", "", "at 12,5%"), 9); got == nil || got.Percent != 50 {
		t.Errorf("percentage: %+v", got)
	}
	if got := moveProgress(lines("copy"), 9); got != nil {
		t.Errorf("nothing: %+v", got)
	}
}

func TestLeft(t *testing.T) {
	for want, s := range map[string]float64{"—": -1, "0s": 0.4, "1m 1s": 60.6, "1h 1m": 3660, "50h 0m": 180000} {
		if got := left(s); got != want {
			t.Errorf("%v: got %s, want %s", s, got, want)
		}
	}
}

func TestVMID(t *testing.T) {
	for id, want := range map[string]string{"100": "100", "qemu/100": "100", "vm:100": "100", "ct:200@pve2": "200", "": "", "networking": "", "local:100": "", "vm:x": ""} {
		if got := (task{id: id}).vmid(); got != want {
			t.Errorf("%s: got %s, want %s", id, got, want)
		}
	}
}

func TestReadQuery(t *testing.T) {
	const now = 1_790_000_000
	for query, check := range map[string]func(archiveQuery) bool{
		"": func(q archiveQuery) bool {
			return q.since == now-day && q.until == now && q.size == 50 && len(q.families) == len(families) && q.page == 0
		},
		"until=9999999999&since=1&pageSize=20&page=-3": func(q archiveQuery) bool {
			return q.until == now && q.since == now-longestWindow && q.size == 20 && q.page == 0
		},
		"since=1790000001&vmid=1x&status=odd": func(q archiveQuery) bool { return q.since == now-day && q.vmid == "" && q.status == "" },
		"families=&vmid= 7 &status=ok&q= Web ": func(q archiveQuery) bool {
			return len(q.families) == 1 && q.vmid == "7" && q.status == "ok" && q.search == "web"
		},
	} {
		values, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		if q := readQuery(values, now); !check(q) {
			t.Errorf("%q: %+v", query, q)
		}
	}
}

// Old tasks give way to new ones, but not those still in progress.
func TestNewest(t *testing.T) {
	even := func(n int) bool { return n%2 == 0 }
	if got := fmt.Sprint(newest([]int{1, 2, 3, 5, 6}, 2, even)); got != "[1 2 3 6]" {
		t.Error(got)
	}
	if got := len(newest([]int{1, 3, 5}, 0, even)); got != 3 {
		t.Error("no limit:", got)
	}
}

// A long log is read in parts, and following one costs at most two reads.
func TestLogPages(t *testing.T) {
	k := apitest.New(t)
	written := 0
	var asked []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.RawQuery)
		start, _ := strconv.Atoi(r.FormValue("start"))
		limit, _ := strconv.Atoi(r.FormValue("limit"))
		var b strings.Builder
		for n := start; n < min(start+limit, written); n++ {
			fmt.Fprintf(&b, `,{"n":%d,"t":"x"}`, n+1)
		}
		fmt.Fprintf(w, `{"data":[%s],"total":%d}`, strings.TrimPrefix(b.String(), ","), written)
	}))
	defer s.Close()
	r := &ref{Call: apitest.Call(t, k, ""), node: "pve1", upid: "UPID:pve1:", open: proxmox.Connection{ID: "c1", BaseURL: s.URL, Token: "root@pam!t=s"}}

	written = linesAtOnce + 7
	if log, err := r.log(); err != nil || len(log) != written || len(asked) != 2 {
		t.Errorf("%d lines in %d reads: %v", len(log), len(asked), err)
	}
	asked, written = nil, mostLines+1
	if log, err := r.log(); err != nil || len(log) != mostLines || len(asked) != mostLines/linesAtOnce {
		t.Errorf("%d lines in %d reads: %v", len(log), len(asked), err)
	}
	asked, written = nil, 200
	if log, total, err := r.tail(190); err != nil || len(log) != 10 || total != 200 || len(asked) != 1 {
		t.Errorf("the end: %d lines of %d in %d reads: %v", len(log), total, len(asked), err)
	}
	asked = nil
	if log, _, err := r.tail(3); err != nil || len(log) != tailLines || log[0].Number != 151 || len(asked) != 2 {
		t.Errorf("far from the end: %d lines in %d reads: %v", len(log), len(asked), err)
	}
	if got := r.ended(time.Now().Unix()); got != 0 {
		t.Errorf("a task that is not listed ended at %d", got)
	}
}

// Each grant shows the tasks of what it covers, and no others.
func TestTasksOfALimitedUser(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`INSERT INTO rbac_permissions (id, name, category, created_at) VALUES ('p', 'connection.view', 'connection', now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r', 'r', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r', id FROM rbac_permissions WHERE name = 'connection.view'`)
	known := guests{"100": {"vmid": 100.0, "node": "pve1", "pool": "apps", "tags": "prod;web"}, "101": {"vmid": 101.0, "node": "pve2"}}
	all := map[string]task{"start of 100": {node: "pve1", id: "100"}, "move of 100": {node: "pve2", id: "vm:100@pve1"}, "backup of 101": {node: "pve2", id: "101"}, "update of pve1": {node: "pve1"}, "of nowhere": {}}
	for _, tt := range []struct{ kind, target, want string }{
		{"connection", "c1", "backup of 101, move of 100, of nowhere, start of 100, update of pve1"},
		{"connection", "c2", ""},
		{"node", "c1:pve1", "start of 100, update of pve1"},
		{"node", "c2:pve1", ""},
		{"vm", "c1:pve1:qemu:100", "move of 100, start of 100"},
		{"vm", "c2:pve1:qemu:100", ""},
		{"tag", "web", "move of 100, start of 100"},
		{"pool", "apps", "move of 100, start of 100"},
		{"pool", "other", ""},
	} {
		apitest.Exec(t, k, `DELETE FROM rbac_user_roles`,
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g', 'root', 'r', '`+tt.kind+`', '`+tt.target+`', 'default', now())`)
		w, err := newWatcher(apitest.Call(t, k, ""))
		if err != nil {
			t.Fatal(err)
		}
		var seen []string
		for name, one := range all {
			if w.sees("c1", one, known) {
				seen = append(seen, name)
			}
		}
		slices.Sort(seen)
		if got := strings.Join(seen, ", "); got != tt.want {
			t.Errorf("%s %s: got %q, want %q", tt.kind, tt.target, got, tt.want)
		}
	}
}
