package reports

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/coverage"
	"github.com/fakebizprez/proxcenter-go/backend/incidents"
	"github.com/fakebizprez/proxcenter-go/backend/inventory"
	"github.com/fakebizprez/proxcenter-go/backend/loadlog"
	"github.com/fakebizprez/proxcenter-go/backend/sla"
)

func stage(t *testing.T) *api.Kit {
	k := apitest.New(t)
	for _, register := range []func(*api.Kit){alerts.Register, coverage.Register, incidents.Register, inventory.Register, loadlog.Register, sla.Register, Register} {
		register(k)
	}
	apitest.Exec(t, k,
		`INSERT INTO rbac_permissions (id, name, category) SELECT v, v, 'x' FROM unnest(ARRAY['reports.view', 'reports.manage', 'alerts.view']) v ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('reader', 'reader', false, now(), now()), ('sender', 'sender', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('reader', 'reports.view'), ('sender', 'reports.view'), ('sender', 'reports.manage')`,
		`INSERT INTO users (id, email, name, role, created_at, updated_at) SELECT v, v || '@example.test', upper(v), 'user', now(), now() FROM unnest(ARRAY['read', 'send', 'part', 'none']) v`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT v, 'default', true, now() FROM unnest(ARRAY['read', 'send', 'part', 'none']) v`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('read', 'read', 'reader', 'global', NULL, 'default', now()), ('send', 'send', 'sender', 'global', NULL, 'default', now()), ('part', 'part', 'sender', 'connection', 'c', 'default', now())`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO frontend_alerts (id, tenant_id, fingerprint, severity, message, source, updated_at) VALUES ('a', 'default', 'f', 'crit', 'pve1 is <away>', 'lab', now())`,
		`INSERT INTO incidents (id, tenant_id, title, severity, started_at, ended_at, cause, created_by, created_at) VALUES
			('i', 'default', 'The power failed', 'crit', now() AT TIME ZONE 'UTC' - interval '3 hours', now() AT TIME ZONE 'UTC' - interval '1 hour', 'a storm', 'x', now()),
			('j', 'default', 'Long ago', 'crit', now() AT TIME ZONE 'UTC' - interval '300 days', now() AT TIME ZONE 'UTC' - interval '299 days', '', 'x', now())`)
	return k
}

func as(t *testing.T, k *api.Kit, user string, do func(*api.Call) error, query, body string, params ...string) (*httptest.ResponseRecorder, int) {
	t.Helper()
	c := apitest.Call(t, k, body, params...)
	c.Caller.UserID, c.Caller.Email = user, user+"@example.test"
	c.R.URL.RawQuery = query
	err := do(c)
	var refused *api.Refusal
	if errors.As(err, &refused) {
		return nil, refused.Status
	}
	if err != nil {
		t.Fatal(err)
	}
	return c.W.(*httptest.ResponseRecorder), 0
}

const (
	everything = "parts=clusters,availability,load,backups,alerts&period=week&zone=America/Chicago"
	weekly     = `{"name":"Weekly – all","parts":["alerts","clusters"],"recipients":["a@example.test","b@example.test"],"every":"week","day":1,"hour":7,"zone":"America/Chicago","enabled":true}`
)

func TestFile(t *testing.T) {
	k := stage(t)
	w, _ := as(t, k, "root", file, everything, "")
	page := w.Body.String()
	for _, want := range []string{"Clusters", "Availability", "Busiest guests", "Backups", "pve1 is &lt;away&gt;", "The power failed", "a storm", "2 h 0 min", "Every guest is in a backup job."} {
		if !strings.Contains(page, want) {
			t.Errorf("%q is not in the report", want)
		}
	}
	for _, no := range []string{"Long ago", "could not be read", "left out", "<away>"} {
		if strings.Contains(page, no) {
			t.Errorf("%q is in the report", no)
		}
	}
	if h := w.Header(); !strings.HasPrefix(h.Get("Content-Disposition"), "attachment; ") || !strings.HasSuffix(h.Get("Content-Disposition"), `.html"`) || h.Get("Content-Security-Policy") != "sandbox" {
		t.Errorf("%v", h)
	}
	// Somebody who may only make reports learns nothing else from them.
	w, _ = as(t, k, "read", file, everything, "")
	if page := w.Body.String(); strings.Count(page, "This part is left out") != 5 || strings.Contains(page, "away") || strings.Contains(page, "power") {
		t.Errorf("%s", page)
	}
}

func TestWhoMay(t *testing.T) {
	k := stage(t)
	w, _ := as(t, k, "root", add, "", weekly)
	var made struct{ Data struct{ ID string } }
	if err := json.Unmarshal(w.Body.Bytes(), &made); err != nil {
		t.Fatal(err)
	}
	id := []string{"id", made.Data.ID}
	for _, tc := range []struct {
		name, user  string
		do          func(*api.Call) error
		query, body string
		params      []string
		want        int
	}{
		{"nobody makes one", "none", file, everything, "", nil, 403},
		{"a part of the tenant is not enough", "part", file, everything, "", nil, 403},
		{"nobody lists", "none", list, "", "", nil, 403},
		{"a reader lists", "read", list, "", "", nil, 0},
		{"a reader does not add", "read", add, "", weekly, nil, 403},
		{"a reader does not change", "read", change, "", weekly, id, 403},
		{"a reader does not send", "read", sendNow, "", "", id, 403},
		{"a reader does not delete", "read", remove, "", "", id, 403},
		{"a part does not add", "part", add, "", weekly, nil, 403},
		{"no parts", "root", file, "parts=&period=week", "", nil, 400},
		{"an unknown part", "root", file, "parts=secrets&period=week", "", nil, 400},
		{"an unknown period", "root", file, "parts=load&period=year", "", nil, 400},
		{"no address", "send", add, "", strings.Replace(weekly, "a@example.test", "a\\r\\nBcc: c@example.test", 1), nil, 400},
		{"a name in an address", "send", add, "", strings.Replace(weekly, "a@example.test", "A <a@example.test>", 1), nil, 400},
		{"a day that some months lack", "send", add, "", strings.Replace(strings.Replace(weekly, `"week"`, `"month"`, 1), `"day":1`, `"day":31`, 1), nil, 400},
		{"an unknown zone", "send", add, "", strings.Replace(weekly, "America/Chicago", "../etc", 1), nil, 400},
		{"a sender changes", "send", change, "", weekly, id, 0},
		{"another report", "send", change, "", weekly, []string{"id", "no"}, 404},
		{"a sender deletes", "send", remove, "", "", id, 0},
	} {
		if _, got := as(t, k, tc.user, tc.do, tc.query, tc.body, tc.params...); got != tc.want {
			t.Errorf("%s: %d, not %d", tc.name, got, tc.want)
		}
	}
	c := apitest.Call(t, k, weekly)
	c.Caller.Tenant = "acme"
	if err := add(c); err == nil {
		t.Error("a tenant with virtual datacenters may send reports")
	}
}

func TestSchedule(t *testing.T) {
	at := func(text string) time.Time {
		v, err := time.Parse(time.RFC3339, text)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for name, tc := range map[string]struct {
		m         mailing
		now, want string
	}{
		"later today":            {mailing{Every: "day", Day: 1, Hour: 7, Zone: "UTC"}, "2026-12-24T06:59:59Z", "2026-12-24T07:00:00Z"},
		"not twice at that time": {mailing{Every: "day", Day: 1, Hour: 7, Zone: "UTC"}, "2026-12-24T07:00:00Z", "2026-12-25T07:00:00Z"},
		"a Monday":               {mailing{Every: "week", Day: 1, Hour: 7, Zone: "UTC"}, "2026-12-24T07:00:00Z", "2026-12-28T07:00:00Z"},
		"a Sunday":               {mailing{Every: "week", Day: 7, Hour: 7, Zone: "UTC"}, "2026-12-24T07:00:00Z", "2026-12-27T07:00:00Z"},
		"the first of the month": {mailing{Every: "month", Day: 1, Hour: 0, Zone: "America/Chicago"}, "2026-12-24T07:00:00Z", "2027-01-01T06:00:00Z"},
		"over the end of summer": {mailing{Every: "day", Day: 1, Hour: 7, Zone: "America/Chicago"}, "2026-10-31T13:00:00Z", "2026-11-01T13:00:00Z"},
		"an hour that is not":    {mailing{Every: "day", Day: 1, Hour: 2, Zone: "America/Chicago"}, "2026-03-07T20:00:00Z", "2026-03-08T07:00:00Z"},
	} {
		if got := next(tc.m, at(tc.now)); !got.Equal(at(tc.want)) {
			t.Errorf("%s: %s, not %s", name, got, tc.want)
		}
	}
}

func TestSending(t *testing.T) {
	k := stage(t)
	letters, port := apitest.MailServer(t)
	yes := func(context.Context) (bool, error) { return true, nil }
	state := func() (m mailing) {
		all, err := read(t.Context(), k, "")
		if err != nil || len(all) != 1 {
			t.Fatalf("%v %v", all, err)
		}
		return all[0]
	}
	as(t, k, "root", add, "", weekly)
	due := state().Next.Add(time.Second)

	if err := sendDue(t.Context(), k, func(context.Context) (bool, error) { return false, nil }, due); err != nil || state().Last != nil {
		t.Errorf("sent without the lease: %v", err)
	}
	if err := sendDue(t.Context(), k, yes, due.Add(-time.Minute)); err != nil || state().Last != nil {
		t.Errorf("sent too early: %v", err)
	}
	if err := sendDue(t.Context(), k, yes, due); err != nil || state().Error != alerts.ErrNoMail.Error() || !state().Next.After(due) {
		t.Errorf("without a mail server: %v %+v", err, state())
	}
	apitest.Exec(t, k, fmt.Sprintf(`INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ('alert_messages', 'default', '{"email":{"enabled":false,"host":"127.0.0.1","port":%d,"security":"none","from":"px@example.test","to":["ops@example.test"]}}', now())`, port))
	due = state().Next.Add(time.Second)
	for range 2 { // the second time it is not due
		if err := sendDue(t.Context(), k, yes, due); err != nil {
			t.Fatal(err)
		}
	}
	letter := <-letters
	for _, want := range []string{"RCPT TO:<a@example.test>", "RCPT TO:<b@example.test>", "multipart/mixed", ".html"} {
		if !strings.Contains(letter, want) {
			t.Errorf("%q is not in the letter", want)
		}
	}
	if strings.Contains(letter, "ops@example.test") {
		t.Error("it went to those who get alerts")
	}
	page := attached(t, letter)
	// It is two weeks later by then, so the incident is not in it.
	if !strings.Contains(page, "pve1 is &lt;away&gt;") || !strings.Contains(page, "Weekly – all") {
		t.Errorf("%d bytes", len(page))
	}
	select {
	case <-letters:
		t.Error("it was sent twice")
	default:
	}
	if m := state(); m.Error != "" || m.Last == nil {
		t.Errorf("%+v", m)
	}

	// The rights of the owner at this moment count.
	id := state().ID
	as(t, k, "send", change, "", weekly, "id", id)
	if m := state(); m.Owner != "send" || m.OwnerName != "SEND" {
		t.Errorf("the owner is %q", m.Owner)
	}
	if _, got := as(t, k, "root", sendNow, "", "", "id", id); got != 0 {
		t.Fatalf("%d", got)
	}
	if page := attached(t, <-letters); strings.Contains(page, "away") || !strings.Contains(page, "This part is left out") {
		t.Error("the report shows what its owner may not see")
	}
	for _, sql := range []string{`DELETE FROM rbac_user_roles WHERE user_id = 'send'`, `UPDATE users SET enabled = false WHERE id = 'send'`, `DELETE FROM users WHERE id = 'send'`} {
		apitest.Exec(t, k, sql)
		if _, got := as(t, k, "root", sendNow, "", "", "id", id); got != 502 || !strings.Contains(state().Error, "its owner") {
			t.Errorf("after %s: %d %q", sql, got, state().Error)
		}
	}
	select {
	case <-letters:
		t.Error("a letter went out for somebody without rights")
	default:
	}
}

// attached returns the file in a letter.
func attached(t *testing.T, letter string) string {
	t.Helper()
	_, coded, _ := strings.Cut(letter, "Content-Disposition")
	_, coded, _ = strings.Cut(coded, "\r\n\r\n")
	coded, _, _ = strings.Cut(coded, "\r\n\r\n--")
	page, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(coded, "\r\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	return string(page)
}
