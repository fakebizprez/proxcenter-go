package gpu

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// stand is a cluster with two cards of one model on node a. What it does not
// know, it refuses.
func stand(t *testing.T, more map[string]string) (*api.Call, proxmox.Connection) {
	answers := map[string]string{
		"/nodes":                  `[{"node":"a","status":"online"}]`,
		"/nodes/a/hardware/pci":   `[{"id":"01:00.0","class":"0x030000","vendor":"0x10de","device":"0x1","vendor_name":"NVIDIA"},{"id":"02:00.0","class":"0x030000","vendor":"0x10de","device":"0x1","vendor_name":"NVIDIA"},{"id":"03:00.0","class":"0x020000","vendor":"0x8086"}]`,
		"/cluster/mapping/pci":    `[{"id":"card","map":["node=a,path=01:00"]},{"id":"net","map":["node=a,path=03:00.0"]}]`,
		"/cluster/resources":      `[{"type":"qemu","vmid":7,"node":"a","name":"seven","status":"running","pool":"p"},{"type":"qemu","vmid":8,"node":"a","status":"stopped"}]`,
		"/nodes/a/qemu/7/pending": `[{"key":"hostpci0","value":"mapping=card"}]`,
		"/nodes/a/qemu/8/pending": `[{"key":"hostpci0","value":"02:00.0"}]`,
		"/nodes/a/qemu/9/pending": `[{"key":"hostpci0","value":"mapping=net","pending":"mapping=card"}]`,
	}
	for path, answer := range more {
		answers[path] = answer
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := answers[strings.TrimPrefix(r.URL.Path, "/api2/json")]
		if answer == "" {
			http.Error(w, "no", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"data":` + answer + `}`))
	}))
	t.Cleanup(s.Close)
	k := apitest.New(t)
	token, err := k.Keys.Encrypt("root@pam!t=x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', $1, $2, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, s.URL, token); err != nil {
		t.Fatal(err)
	}
	return &api.Call{Kit: k, R: httptest.NewRequest("GET", "/", nil)}, proxmox.Connection{ID: "c", BaseURL: s.URL, Token: "root@pam!t=x"}
}

func TestRefuseCards(t *testing.T) {
	type values = map[string]any
	for name, tt := range map[string]struct {
		written, previous values
		held              map[string][]any
		answers           map[string]string
		want              error
	}{
		"nothing":              {written: values{"scsi0": "mapping=card"}},
		"a network card":       {written: values{"hostpci0": "mapping=net"}},
		"a card":               {written: values{"hostpci0": "mapping=card"}, want: errOther},
		"by its address":       {written: values{"hostpci0": "01:00,pcie=1"}, want: errOther},
		"the same card":        {written: values{"hostpci0": "mapping=card,pcie=1"}, previous: values{"hostpci0": "mapping=card"}},
		"over a card":          {written: values{"hostpci0": "mapping=net"}, held: map[string][]any{"hostpci0": {"mapping=card"}}, want: errOther},
		"an unknown mapping":   {written: values{"hostpci0": "mapping=what"}},
		"while mappings fail":  {written: values{"hostpci0": "mapping=net"}, answers: map[string]string{"/cluster/mapping/pci": ""}, want: errUnclear},
		"while the node fails": {written: values{"hostpci0": "03:00.0"}, answers: map[string]string{"/nodes/a/hardware/pci": ""}, want: errUnclear},
		"while another node is off": {written: values{"hostpci0": "mapping=what"}, want: errUnclear,
			answers: map[string]string{"/nodes": `[{"node":"a","status":"online"},{"node":"b","status":"offline"}]`}},
	} {
		t.Run(name, func(t *testing.T) {
			c, conn := stand(t, tt.answers)
			err := RefuseCards(c, conn, "a", tt.written, tt.previous, tt.held)
			if (err == nil) != (tt.want == nil) || tt.want == errUnclear != (err == errUnclear) {
				t.Errorf("got %v", err)
			}
		})
	}
}

var errOther = code(http.StatusConflict, "")

func TestAdmit(t *testing.T) {
	c, conn := stand(t, nil)
	apitest.Exec(t, c.Kit, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v', 't', 'c', 'v', 'v', 'p')`,
		`INSERT INTO vdc_gpu_quotas (id, vdc_id, kind, model_key, model_name, profile_name, count, updated_at) VALUES ('q', 'v', 'whole', '0x10de:0x1', 'x', '', 2, now())`)
	devices := map[string]any{"hostpci0": "mapping=card"}
	if _, err := Admit(c, conn, "v", "p", "a", "20", map[string]any{"hostpci0": "mapping=net"}, ""); err != nil {
		t.Errorf("a network card: %v", err)
	}
	release, err := Admit(c, conn, "v", "p", "a", "20", devices, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Admit(c, conn, "v", "p", "a", "21", devices, ""); err == nil {
		t.Error("a second guest fits while the first is being made")
	}
	if _, err := Admit(c, conn, "v", "p", "a", "7", devices, "7"); err != nil {
		t.Errorf("a guest cannot replace itself: %v", err)
	}
	release()
	held, err := HeldDevices(c, conn, "a", "9")
	if err != nil || len(held["hostpci0"]) != 2 {
		t.Error(held, err)
	}
}

// Two passes count the time between them, and never more than two intervals.
func TestHoursOfUse(t *testing.T) {
	c, _ := stand(t, nil)
	at := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	pass := func(after time.Duration) {
		t.Helper()
		at = at.Add(after)
		if err := samplePass(t.Context(), c.Kit, at); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		var got string
		if err := c.DB.QueryRow(t.Context(), `SELECT string_agg(concat_ws(' ', vmid, model_name, running_seconds, reserved_seconds, tenant_name), ', ' ORDER BY vmid) FROM gpu_usage_hours`).Scan(&got); err != nil || got != want {
			t.Errorf("got %q, want %q (%v)", got, want, err)
		}
	}
	pass(0)
	check("7 NVIDIA 0x1 300 0 Provider, 8 NVIDIA 0x1 0 300 Provider")
	pass(time.Minute) // too early
	pass(4 * time.Minute)
	check("7 NVIDIA 0x1 600 0 Provider, 8 NVIDIA 0x1 0 600 Provider")
	pass(50 * time.Minute)
	check("7 NVIDIA 0x1 1200 0 Provider, 8 NVIDIA 0x1 0 1200 Provider")
	// A clock that was set back bills nothing twice: it counts again when it is past the
	// last pass.
	pass(-time.Hour)
	for range 11 {
		pass(5 * time.Minute)
	}
	check("7 NVIDIA 0x1 1200 0 Provider, 8 NVIDIA 0x1 0 1200 Provider")
	pass(5 * time.Minute)
	apitest.Exec(t, c.Kit, `INSERT INTO settings (key, tenant_id, value) VALUES ('gpu.billing', 'default', '{"enabled": false, "retentionDays": 1}')`)
	pass(48 * time.Hour)
	var left int
	if err := c.DB.QueryRow(t.Context(), `SELECT count(*) FROM gpu_usage_hours`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d old rows left (%v)", left, err)
	}
	var gone string
	if err := c.DB.QueryRow(t.Context(), `SELECT string_agg(history || to_char(until, ' YYYY-MM-DD HH24:MI'), ', ') FROM history_deleted`).Scan(&gone); err != nil || gone != "gpu_usage_hours 2026-05-02 10:55" {
		t.Errorf("the hours were deleted until %q (%v)", gone, err)
	}
}

func TestParseSettings(t *testing.T) {
	for in, ok := range map[string]bool{
		`{}`: true, `null`: false, `[]`: false, `{"enabled":null}`: false, `{"intervalMinutes":0}`: false, `{"retentionDays":3650}`: true, `{"currency":"EURO"}`: false, `{"prices":null}`: false,
		`{"prices":[{"modelKey":"a"}]}`: true, `{"prices":[{"modelKey":""}]}`: false, `{"prices":[{"modelKey":"a","label":null}]}`: false, `{"prices":[{"modelKey":"a","runningHourly":100001}]}`: false, `{"prices":[5]}`: false,
	} {
		var v any
		if err := json.Unmarshal([]byte(in), &v); err != nil {
			t.Fatal(err)
		}
		if _, got := parseSettings(v); got != ok {
			t.Errorf("%s: %v", in, got)
		}
	}
}
