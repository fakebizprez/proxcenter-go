package templates

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/once"
)

// The rest of a deployment goes on after its answer, so a repeated answer leads
// to the same record, whatever became of it.
func TestDeployOnce(t *testing.T) {
	s := newCluster(t, "once")
	Register(s.kit)
	apitest.Exec(t, s.kit, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 't', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('ann', 'ann', 'role_super_admin', 'global', 't', now())`,
		`UPDATE vdc_quotas SET max_vms = 50`) // so that no limit does the work of the key
	type answer struct {
		status   int
		replayed string
		text     string
		Code     string     `json:"code"`
		Look     once.Thing `json:"look"`
	}
	send := func(vmid int, storage, key string) answer {
		w := apitest.Ask(t, s.kit, "ann", "POST", "/api/v1/templates/deploy",
			`{"connectionId":"c","node":"a","storage":"`+storage+`","vmid":`+strconv.Itoa(vmid)+`,"vmName":"web-1","imageSlug":"x","hardware":{"networkBridge":"net"}}`, once.Header, key)
		a := answer{status: w.Code, replayed: w.Header().Get(once.Replayed), text: w.Body.String()}
		_ = json.Unmarshal(w.Body.Bytes(), &a)
		return a
	}

	// A refusal stores nothing, so the key is free.
	if a := send(100, "other", "one"); a.status != http.StatusForbidden || a.Code != "" {
		t.Errorf("a refusal: %+v", a)
	}

	s.drop = true // the answer about the guest is lost later
	answers := make([]answer, 6)
	var all sync.WaitGroup
	for i := range answers {
		all.Go(func() { answers[i] = send(100, "fast", "one") })
	}
	all.Wait()
	first := slices.IndexFunc(answers, func(a answer) bool { return a.replayed == "false" && a.status == http.StatusOK })
	if first < 0 {
		t.Fatalf("none ran: %+v", answers)
	}
	for i, a := range answers {
		if i != first && !(a.Code == "ONCE_RUNNING" || a.replayed == "true" && a.text == answers[first].text) {
			t.Errorf("another at the same time: %+v", a)
		}
	}
	var status string
	for range 500 {
		if err := s.kit.DB.QueryRow(t.Context(), `SELECT status FROM deployments`).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if status == "failed" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if again := send(100, "fast", "one"); status != "failed" || again.replayed != "true" || again.text != answers[first].text {
		t.Errorf("the deployment is %s, and the answer %+v, want that of then: %s", status, again, answers[first].text)
	}
	if fresh := send(101, "fast", "one"); fresh.status != http.StatusUnprocessableEntity || fresh.Look != (once.Thing{Kind: "guest", ID: "100", Name: "web-1", Connection: "c", Node: "a"}) {
		t.Errorf("a fresh number: %+v", fresh)
	}
	var records int
	if err := s.kit.DB.QueryRow(t.Context(), `SELECT count(*) FROM deployments`).Scan(&records); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if records != 1 || s.made != 1 {
		t.Errorf("%d records, and Proxmox was asked %d times", records, s.made)
	}
}
