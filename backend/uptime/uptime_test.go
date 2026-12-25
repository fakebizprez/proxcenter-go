package uptime

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func TestObjects(t *testing.T) {
	rows := func(text string) (out []tenant.Row) {
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	got := map[string]string{}
	for _, o := range objects(rows(`[
		{"type":"node","node":"a","status":"online"}, {"type":"node","node":"b","status":"online","hastate":"maintenance"},
		{"type":"node","node":"c","status":"offline"}, {"type":"node","node":"d","status":"unknown"},
		{"type":"qemu","vmid":1,"node":"a","status":"running","name":"web","pool":"p","tags":"x;y;x"}, {"type":"qemu","vmid":2,"node":"a","status":"stopped"},
		{"type":"lxc","vmid":3,"node":"c","status":"unknown"}, {"type":"lxc","vmid":4,"node":"d","status":"unknown"},
		{"type":"qemu","vmid":5,"node":"a","status":"stopped","template":1}, {"type":"storage","storage":"local","node":"a"}
	]`), rows(`[{"type":"cluster","name":"lab","quorate":1},{"type":"node","name":"a","online":1},{"type":"node","name":"b","online":1},{"type":"node","name":"c","online":0}]`)) {
		got[strings.TrimSpace(o.Kind+" "+o.ID)] = o.State + fmt.Sprint(o.Tags)
	}
	want := map[string]string{"cluster": "up[]", "node a": "up[]", "node b": "maintenance[]", "node c": "down[]", "node d": "[]", "guest 1": "up[x y]", "guest 2": "down[]", "guest 3": "down[]", "guest 4": "[]"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v, not %v", got, want)
	}
	if o := objects(nil, rows(`[{"type":"cluster","quorate":0}]`)); o[0].State != down {
		t.Error("a cluster without its majority is up")
	}
	if o := objects(nil, rows(`[{"type":"node","name":"alone","online":1}]`)); o[0].State != up {
		t.Error("a node without a cluster is down")
	}
}

func TestFigure(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	all := []seen{{at(-100), at(1000)}}
	web := Ref{"c", Guest, "1"}
	onNode := func(node string) func(Ref, string) bool { return func(_ Ref, n string) bool { return n == node } }
	for name, tc := range map[string]struct {
		states  []state
		seen    []seen
		windows []Window
		want    Figures // in minutes
		spans   string
	}{
		"always up":                             {[]state{{at(-50), up, "a"}}, all, nil, Figures{Up: 60}, ""},
		"never seen":                            {nil, all, nil, Figures{}, ""},
		"an outage":                             {[]state{{at(-50), up, "a"}, {at(10), down, "a"}, {at(15), up, "a"}}, all, nil, Figures{Up: 55, Down: 5, Outages: 1}, "10-15 down"},
		"down from before":                      {[]state{{at(-50), down, "a"}, {at(15), up, "a"}}, all, nil, Figures{Up: 45, Down: 15, Outages: 1}, "0-15 down"},
		"a move while it is down is one outage": {[]state{{at(-50), down, "a"}, {at(5), down, "b"}, {at(15), up, "b"}}, all, nil, Figures{Up: 45, Down: 15, Outages: 1}, "0-15 down"},
		"made and deleted":                      {[]state{{at(20), up, "a"}, {at(40), gone, "a"}}, all, nil, Figures{Up: 20}, ""},
		"not measured":                          {[]state{{at(-50), up, "a"}, {at(30), down, "a"}}, []seen{{at(-100), at(10)}, {at(30), at(1000)}}, nil, Figures{Up: 10, Unmeasured: 20, Down: 30, Outages: 1}, "10-30 unmeasured, 30-60 down"},
		"nothing at all measured":               {[]state{{at(-50), up, "a"}}, nil, nil, Figures{Unmeasured: 60}, "0-60 unmeasured"},
		"planned work":                          {[]state{{at(-50), up, "a"}, {at(10), down, "a"}, {at(30), up, "a"}}, all, []Window{{at(5), at(20), onNode("a")}}, Figures{Up: 35, Maintenance: 15, Down: 10, Outages: 1}, "5-20 maintenance, 20-30 down"},
		"work on the node it left":              {[]state{{at(-50), up, "a"}, {at(10), up, "b"}}, all, []Window{{at(0), at(60), onNode("a")}}, Figures{Up: 50, Maintenance: 10}, "0-10 maintenance"},
		"work that is over":                     {[]state{{at(-50), up, "a"}}, all, []Window{{at(-20), at(-10), onNode("a")}, {at(60), at(90), onNode("a")}}, Figures{Up: 60}, ""},
		"node in maintenance":                   {[]state{{at(-50), maintenance, ""}, {at(20), up, ""}}, all, nil, Figures{Up: 40, Maintenance: 20}, "0-20 maintenance"},
	} {
		f, spans := figure(web, tc.states, tc.seen, tc.windows, at(0), at(60))
		var text []string
		for _, s := range spans {
			text = append(text, fmt.Sprintf("%.0f-%.0f %s", s.From.Sub(start).Minutes(), s.To.Sub(start).Minutes(), s.State))
		}
		want := Figures{tc.want.Up * 60, tc.want.Down * 60, tc.want.Maintenance * 60, tc.want.Unmeasured * 60, tc.want.Outages}
		if got := strings.Join(text, ", "); f != want || got != tc.spans {
			t.Errorf("%s: %+v %q, not %+v %q", name, f, got, want, tc.spans)
		}
	}
	if (Figures{}).Availability() != nil || *(Figures{Up: 999, Down: 1}).Availability() != 99.9 || *(Figures{Up: 30, Down: 20, Unmeasured: 50, Maintenance: 900}).Coverage() != 50 {
		t.Error("the shares are wrong")
	}
}

// lab adds a cluster that answers with what its text says.
func lab(t *testing.T) (*api.Kit, *atomic.Pointer[string]) {
	k := apitest.New(t)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	guests := new(atomic.Pointer[string])
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		text := guests.Load()
		switch {
		case text == nil:
			http.Error(w, "", http.StatusInternalServerError)
		case strings.HasSuffix(r.URL.Path, "/cluster/status"):
			_, _ = fmt.Fprint(w, `{"data":[{"type":"cluster","name":"lab","quorate":1},{"type":"node","name":"a","online":1}]}`)
		default:
			_, _ = fmt.Fprintf(w, `{"data":[{"type":"node","node":"a","status":"online"}%s]}`, *text)
		}
	}))
	t.Cleanup(s.Close)
	sealed, err := k.Keys.Encrypt("root@pam!t=secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', $1, true, $2, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, s.URL, sealed); err != nil {
		t.Fatal(err)
	}
	return k, guests
}

func TestWatch(t *testing.T) {
	k, says := lab(t)
	w := &watch{kit: k}
	start := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	say := func(text string) { says.Store(&text) }
	const web, off = `,{"type":"qemu","vmid":1,"name":"web","node":"a","status":"running","tags":"gold"}`, `,{"type":"qemu","vmid":1,"name":"web","node":"a","status":"stopped","tags":"gold"}`
	read := func(from, to int) {
		t.Helper()
		for m := from; m < to; m++ {
			if err := w.pass(t.Context(), at(m)); err != nil {
				t.Fatal(err)
			}
		}
	}
	say(web)
	read(0, 10)
	say(off)
	read(10, 14)
	say(web)
	read(14, 20)
	says.Store(nil) // the cluster does not answer
	read(20, 30)
	say(web)
	read(30, 41)
	say("") // the guest is deleted
	read(41, 45)
	objects, err := Objects(t.Context(), k, []string{"c"}, []string{Guest, Node, Cluster})
	if err != nil || len(objects) != 3 {
		t.Fatalf("%+v %v", objects, err)
	}
	results, err := Measure(t.Context(), k, objects, at(0), at(60), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if r.Kind != Guest {
			if r.Up != 33*60 || r.Down != 0 { // to 19, and from 30 to 44
				t.Errorf("%s %+v", r.Kind, r.Figures)
			}
			continue
		}
		if r.Name != "web" || r.Now != gone || r.Figures != (Figures{Up: (10 + 5 + 11) * 60, Down: 4 * 60, Unmeasured: 11 * 60, Outages: 1}) {
			t.Errorf("the guest %+v", r)
		}
	}
	var changes, times int
	if err := k.DB.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM uptime_states), (SELECT count(*) FROM uptime_seen)`).Scan(&changes, &times); err != nil || changes != 6 || times != 2 {
		t.Errorf("%d rows of changes and %d of times, %v", changes, times, err)
	}

	// Old rows go, and the last state before the limit stays.
	apitest.Exec(t, k, `INSERT INTO settings (key, tenant_id, value) VALUES ('sla.retention_days', 'default', '30')`,
		`UPDATE uptime_states SET since = since - interval '40 days'`, `UPDATE uptime_seen SET from_at = from_at - interval '40 days', to_at = to_at - interval '40 days'`)
	if err := w.clean(t.Context(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var left string
	if err := k.DB.QueryRow(t.Context(), `SELECT string_agg(kind || state, ' ' ORDER BY kind) || ' ' || (SELECT count(*) FROM uptime_seen) || ' ' || (SELECT count(*) FROM uptime_objects) FROM uptime_states`).Scan(&left); err != nil || left != "clusterup nodeup 0 2" {
		t.Errorf("after cleaning %q %v", left, err)
	}
}

func TestStateThatIsNotKnown(t *testing.T) {
	k, says := lab(t)
	w := &watch{kit: k}
	for i, status := range []string{"unknown", "running", "unknown", "stopped"} {
		text := `,{"type":"lxc","vmid":2,"name":"dns","node":"a","status":"` + status + `"}`
		says.Store(&text)
		if err := w.pass(t.Context(), time.Now().UTC().Add(time.Duration(i-10)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	var got string
	if err := k.DB.QueryRow(t.Context(), `SELECT string_agg(state, ' ' ORDER BY since) FROM uptime_states WHERE kind = 'guest'`).Scan(&got); err != nil || got != "up down" {
		t.Errorf("%q %v", got, err)
	}
}
