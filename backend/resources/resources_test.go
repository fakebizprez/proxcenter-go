package resources

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func same[T comparable](t *testing.T, what string, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

// The expected texts were printed by Node 24.
func TestDates(t *testing.T) {
	for locale, want := range map[string][4]string{
		"en": {"Mar 1", "Dec 1", "March 24, 2026", "August 24, 2026"}, "fr": {"1 mars", "1 déc.", "24 mars 2026", "24 août 2026"},
		"de": {"1. März", "1. Dez.", "24. März 2026", "24. August 2026"}, "es": {"1 mar", "1 dic", "24 de marzo de 2026", "24 de agosto de 2026"},
		"zh-CN": {"3月1日", "12月1日", "2026年3月24日", "2026年8月24日"}, "zh-TW": {"3月1日", "12月1日", "2026年3月24日", "2026年8月24日"}, "ko": {"3월 1일", "12월 1일", "2026년 3월 24일", "2026년 8월 24일"},
	} {
		day := func(month time.Month, day int) time.Time { return time.Date(2026, month, day, 0, 0, 0, 0, time.UTC) }
		same(t, locale, [4]string{shortDay(day(3, 1), locale), shortDay(day(12, 1), locale), longDay(day(3, 24), locale), longDay(day(8, 24), locale)}, want)
	}
	same(t, "September in Spanish", shortDay(time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), "es"), "1 sept")
}

func TestWords(t *testing.T) {
	for _, locale := range locales {
		if len(words[locale]) != len(words["en"]) || languages[locale] == "" {
			t.Errorf("%s lacks a text", locale)
		}
	}
}

func TestDaysUntil(t *testing.T) {
	for _, c := range []struct {
		value, slope, limit float64
		want                int // -1 for never
	}{{50, 0, 90, -1}, {95, -1, 90, -1}, {95, 0.1, 90, 0}, {50, 1, 90, 40}, {50, 0.3, 90, 134}, {50, 0.1, 90, -1}, {50, 0.11, 90, 364}} {
		got := -1
		if d := daysUntil(c.value, c.slope, c.limit); d != nil {
			got = *d
		}
		same(t, "days", got, c.want)
	}
}

func TestHealthIsWithinItsLimits(t *testing.T) {
	limits := Thresholds{Limits{80, 90}, Limits{80, 90}, Limits{80, 90}}
	now := 0
	worst := []warning{{days: &now}, {days: &now}, {days: &now}}
	same(t, "worst", health(figures{cpu: 99, ram: 99, storageUsed: 99, storageTotal: 100}, worst, limits), 0)
	same(t, "best", health(figures{cpu: 40, ram: 50, storageUsed: 1, storageTotal: 100, efficiency: 90}, nil, limits), 100)
	same(t, "nothing", health(figures{efficiency: 100}, nil, limits), 92)
}

func TestWatts(t *testing.T) {
	const zone = "/sys/class/powercap/intel-rapl:"
	one := func(uptime, energy string) string {
		return "/proc/uptime:" + uptime + " 1\n" + zone + "0/name:package-0\n" + zone + "0/energy_uj:" + energy + "\n"
	}
	for name, c := range map[string]struct {
		output string
		watts  float64
		ok     bool
	}{
		"two reads":        {one("10.00", "1000000") + one("12.00", "201000000"), 100, true},
		"one read":         {one("10.00", "1"), 0, false},
		"too close":        {one("10.00", "1") + one("10.40", "5"), 0, false},
		"unreadable":       {"/proc/uptime:1 1\n" + zone + "0/name:package-0\n/proc/uptime:2 1\n", 0, false},
		"began again":      {one("1", "5") + one("2", "1"), 0, false},
		"too much":         {one("1", "0") + one("2", "2001000000"), 0, false},
		"noise in between": {"hello\n" + one("1", "0") + "sudo: x\n" + one("2", "3000000"), 3, true},
	} {
		watts, ok := wattsIn(c.output)
		same(t, name, watts, c.watts)
		same(t, name, ok, c.ok)
	}
}

func TestFileName(t *testing.T) {
	for in, want := range map[string]string{
		"capacity-All clusters-2026": "capacity-Allclusters-2026", `capacity-../../etc/"x"`: "capacity-etc-x", "a\r\nb: é<c>": "ab:-c", "--": "",
	} {
		same(t, in, fileName(in), want)
	}
}

func TestSize(t *testing.T) {
	for in, want := range map[float64]string{0: "0 B", 1000: "1000 B", 1536: "1.5 KB", 5 << 30: "5 GB", 1 << 60: "1024 PB"} {
		same(t, "size", size(in), want)
	}
}

func TestModelAddress(t *testing.T) {
	for in, want := range map[string]string{
		"http://Ollama.lan:11434/": "http://ollama.lan:11434", "https://user:pw@x.test/v1//?a=b#c": "https://x.test/v1", "http://127.0.0.1": "http://127.0.0.1",
		"http://169.254.169.254/latest": "", "http://[FD00:EC2::254]/": "", "ftp://x.test": "", "x.test": "", "": "",
	} {
		got, err := modelAddress(in)
		same(t, in, got, want)
		same(t, in+" fails", err != nil, want == "")
	}
	// A name that leads there is refused when it is dialed.
	if _, err := outbound.Get("http://169.254.169.254/"); err == nil || !strings.Contains(err.Error(), "cloud") {
		t.Errorf("a forbidden address was dialed: %v", err)
	}
}

// spoken answers instead of the servers of a provider.
type spoken struct{ address, key, body, answer string }

func (s *spoken) RoundTrip(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	s.address, s.key, s.body = r.URL.String(), r.Header.Get("Authorization")+r.Header.Get("X-Api-Key"), string(body)
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(s.answer)), Request: r}, nil
}

func TestProviders(t *testing.T) {
	kept := outbound
	t.Cleanup(func() { outbound = kept })
	for name, c := range map[string]struct {
		model                       model
		answer, address, key, sends string
	}{
		"OpenAI": {model{"openai", "m", openAI, "k"}, `{"output": [{"type": "reasoning"}, {"type": "message", "content": [{"type": "output_text", "text": "{\"a\""}, {"type": "refusal"}, {"type": "output_text", "text": ": 1}"}]}]}`,
			"https://api.openai.com/v1/responses", "Bearer k", `{"input":"question","instructions":"role","max_output_tokens":4096,"model":"m","store":false}`},
		"Anthropic": {model{"anthropic", "m", anthropic, "k"}, `{"content": [{"type": "thinking", "text": "no"}, {"type": "text", "text": "Sure: {\"a\": 1}"}]}`,
			"https://api.anthropic.com/v1/messages", "k", `{"max_tokens":4096,"messages":[{"role":"user","content":"question"}],"model":"m","system":"role"}`},
	} {
		s := &spoken{answer: c.answer}
		outbound = &http.Client{Transport: s}
		got, err := c.model.ask(t.Context(), "role", "question")
		answer, _ := got.(Row)
		if err != nil || answer["a"] != 1.0 {
			t.Errorf("%s: got %v, %v", name, got, err)
		}
		same(t, name, s.address, c.address)
		same(t, name, s.key, c.key)
		same(t, name, s.body, c.sends)
	}
	outbound = &http.Client{Transport: &spoken{answer: `{"choices": []}`}}
	if got, err := (&model{provider: "openai", address: "http://x.test/v1"}).ask(t.Context(), "", ""); got != nil || err != nil {
		t.Errorf("no choices: got %v, %v", got, err)
	}
}

func TestLocalModel(t *testing.T) {
	k := apitest.New(t)
	up := true
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up || r.URL.Path != "/api/tags" {
			w.WriteHeader(500)
		}
	}))
	defer s.Close()
	k.Getenv = func(name string) string { return map[string]string{"OLLAMA_URL": s.URL + "/"}[name] }
	c := apitest.Call(t, k, "")
	m, err := chooseModel(c)
	if err != nil || m == nil || m.address != s.URL || m.name() != "ollama:llama3.1:8b" {
		t.Errorf("got %+v, %v", m, err)
	}
	up = false
	if m, err := chooseModel(c); m != nil || err != nil {
		t.Errorf("a server that fails: got %+v, %v", m, err)
	}
	up = true
	apitest.Exec(t, k, `INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ('ai', 'default', '{"enabled": false}', now())`)
	if m, err := chooseModel(c); m != nil || err != nil {
		t.Errorf("switched off: got %+v, %v", m, err)
	}
}

func TestCopies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, calls := newCopies(), 0
		get := func(key, target string, again, fails bool) any {
			v, err := c.get(t.Context(), key, target, again, func(context.Context) (any, bool) {
				calls++
				time.Sleep(time.Second)
				return calls, fails
			})
			if err != nil {
				t.Error(err)
			}
			return v
		}
		// Those who come together share one.
		var all sync.WaitGroup
		for range 5 {
			all.Go(func() { same(t, "together", get("a", "m", true, false), any(1)) })
		}
		all.Wait()
		same(t, "kept", get("a", "m", false, false), any(1))
		same(t, "kept without asking", c.kept("a", "m"), any(1))
		same(t, "another model", c.kept("a", "n"), any(nil))
		same(t, "another model", get("a", "n", false, false), any(2))
		same(t, "asked again", get("a", "n", true, true), any(3))
		time.Sleep(keepFailed + time.Second)
		same(t, "after a failure", get("a", "n", false, false), any(4))
		time.Sleep(keepFailed + time.Second)
		same(t, "after a success", get("a", "n", false, false), any(4))
		time.Sleep(keepCopy)
		same(t, "old", get("a", "n", false, false), any(5))
		for i := range mostCopies {
			get(strings.Repeat("k", i+1), "m", false, false)
		}
		same(t, "room", len(c.by), mostCopies)
		same(t, "order", len(c.order), mostCopies)
		same(t, "the oldest is gone", c.kept("a", "n"), any(nil))

		// A caller who leaves does not stop the work for the others.
		ctx, leave := context.WithCancel(t.Context())
		leave()
		if _, err := c.get(ctx, "b", "m", false, func(ctx context.Context) (any, bool) { return ctx.Err() == nil, false }); err == nil {
			t.Error("a caller who left got an answer")
		}
		synctest.Wait()
		same(t, "finished anyway", c.kept("b", "m"), any(true))
	})
}

func TestModelMayNotLowerARisk(t *testing.T) {
	soon, late := 10, 200
	low := false
	d := digest{limits: Thresholds{Limits{80, 90}, Limits{80, 90}, Limits{80, 90}}, subjects: []subject{
		{ref: "estate", kind: "estate", name: "all", lines: map[string]line{"cpu": {percent: 5}, "ram": {percent: 5}, "storage": {percent: 95}}},
		{ref: "c1", kind: "cluster", name: "lab", of: &Cluster{WithoutOne: WithoutOne{Applicable: true, Largest: new(string), OK: &low}}, lines: map[string]line{"cpu": {warning: warning{days: &soon}}, "ram": {}, "storage": {warning: warning{days: &late}}}},
	}}
	check := func(reply string) (out []string) {
		var v any
		if err := json.Unmarshal([]byte(reply), &v); err != nil {
			t.Fatal(err)
		}
		in := insights{}
		if !in.check(v, d) {
			return nil
		}
		for _, r := range in.Outlook {
			out = append(out, r.Ref+" "+r.Resource+" "+r.Risk+" "+r.Explanation+r.ExplanationKey)
		}
		return out
	}
	// The rules word what the model got wrong, and add what it left out.
	same(t, "too low", strings.Join(check(`{"outlook": [{"ref": "c1", "resource": "cpu", "risk": "low", "explanation": "fine"}]}`), "; "), "c1 ram high explainNPlusOneEmpty; c1 cpu high explainRunway")
	same(t, "named", strings.Join(check(`{"outlook": [{"ref": "c1", "resource": "ram", "risk": "high", "explanation": "No N+1."}, {"ref": "c1", "resource": "cpu", "risk": "high", "explanation": "soon"}]}`), "; "), "c1 cpu high soon; c1 ram high No N+1.")
	for _, nothing := range []string{`null`, `[]`, `{}`, `{"outlook": 5}`, `{"summary": 5, "outlook": [{"ref": "x"}, 5, null]}`} {
		if out := check(nothing); out != nil {
			t.Errorf("%s: got %v", nothing, out)
		}
	}
}

func TestReadingsAreShared(t *testing.T) {
	k := apitest.New(t)
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		time.Sleep(20 * time.Millisecond)
		_, _ = io.WriteString(w, `{"data": []}`)
	}))
	defer s.Close()
	token, err := k.Keys.Encrypt("root@pam!x=1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('c1', 'lab', 'pve', $1, true, $2, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, s.URL, token); err != nil {
		t.Fatal(err)
	}
	r := &readings{kit: k, by: map[string]*entry{}}
	var all sync.WaitGroup
	for range 10 {
		all.Go(func() {
			if one, err := r.of(t.Context(), "c1"); one == nil || err != nil {
				t.Errorf("got %v, %v", one, err)
			}
		})
	}
	all.Wait()
	same(t, "calls", calls.Load(), int32(3))
	if one, err := r.of(t.Context(), "gone"); one != nil || err != nil {
		t.Errorf("an unknown connection: got %v, %v", one, err)
	}
	r.by["c1"].at = time.Now().Add(-keepReading)
	if _, err := r.of(t.Context(), "c1"); err != nil {
		t.Error(err)
	}
	same(t, "calls after a minute", calls.Load(), int32(6))
}

// A narrowed caller gets the figures of what is granted, and nothing they see
// is stored as the health of the tenant.
func TestNarrowedOverview(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k, `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c1', 'one', 'pve', 'https://192.0.2.1', '', now()), ('c2', 'two', 'pve', 'https://192.0.2.1', '', now()) RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO rbac_permissions (id, name, category, created_at) VALUES ('p', 'connection.view', 'connection', now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r', 'r', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r', id FROM rbac_permissions WHERE name = 'connection.view'`,
		`DELETE FROM rbac_user_roles`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g', 'root', 'r', 'connection', 'c1', 'default', now())`)
	a := &area{readings: &readings{kit: k, by: map[string]*entry{}}, power: &meter{kit: k, by: map[string]measured{}}, forecasts: newCopies(), plans: newCopies()}
	done := make(chan struct{})
	close(done)
	node := func(name string) *reading {
		return &reading{nodes: []Row{{"node": name, "status": "online", "maxcpu": 4.0, "maxmem": 100.0, "mem": 50.0}}}
	}
	for id, r := range map[string]*reading{"c1": node("a"), "c2": node("b")} {
		a.readings.by[id] = &entry{at: time.Now(), done: done, reading: r}
	}
	see := func(query string) (*Overview, bool) {
		c := apitest.Call(t, k, "")
		c.R.URL.RawQuery = query
		o, found, err := a.look(c)
		if err != nil {
			t.Fatal(err)
		}
		return o, found
	}
	o, found := see("")
	if !found || len(o.Connections) != 1 || len(o.Nodes) != 1 || o.Nodes[0].Name != "a" || o.KPIs.CPU.Total != 4 || len(o.Scores) != 0 {
		t.Errorf("got %+v", o)
	}
	if o, found := see("connectionId=c2"); found || o.figured != nil || len(o.Nodes) != 0 {
		t.Errorf("another cluster: got %+v", o)
	}
	if o, _ := see("connectionId=c1"); len(o.Scores) != 1 {
		t.Errorf("the granted cluster has no health: %+v", o.Scores)
	}
	var stored string
	if err := k.DB.QueryRow(t.Context(), `SELECT string_agg(coalesce(connection_id, 'all'), ' ') FROM health_score_history`).Scan(&stored); err != nil || stored != "c1" {
		t.Errorf("stored %q, %v", stored, err)
	}
}
