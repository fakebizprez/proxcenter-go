package mcp

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// open lets agents make changes with a token.
func (s *stand) open(token, ask string) {
	s.Helper()
	apitest.Exec(s.T, s.Kit, `INSERT INTO api_token_mcp (token_id, changes, ask) VALUES ('`+token+`', true, '`+ask+`') ON CONFLICT (token_id) DO UPDATE SET changes = true, ask = excluded.ask`)
}

const box = "c1:lxc:a:102"

func TestChangesNeedTheSwitch(t *testing.T) {
	w := newWorld(t)
	id, secret := w.token("acme", "ann", nil, "vms:read", "vms:power")
	reader, other := w.token("acme", "ann", nil, "vms:read")
	started := func() bool { return w.one.Guest(102).Status == "running" }
	refused := func(what, secret string) {
		t.Helper()
		a := w.agent(secret)
		if slices.Contains(names(t, a), "start_guest") {
			t.Errorf("%s: the tool is in the list", what)
		}
		if _, err := a.CallTool(t.Context(), call("start_guest", map[string]any{"guest": box})); err == nil || started() {
			t.Errorf("%s: %v, and it runs: %v", what, err, started())
		}
	}
	refused("switched off", secret)
	w.open(reader, askDangerous)
	refused("without the scope", other)

	w.open(id, askDangerous)
	a := w.agent(secret)
	if got := names(t, a); !slices.Contains(got, "start_guest") || !slices.Contains(got, "stop_guest") || slices.Contains(got, "delete_guest") {
		t.Errorf("switched on: %v", got)
	}
	r := w.use(a, "start_guest", map[string]any{"guest": box})
	if r.IsError || !started() || !strings.Contains(textOf(r), "UPID:a:") {
		t.Fatalf("switched on: %s, runs: %v", textOf(r), started())
	}
	// One row, which is that of the route for tokens, with the name of the tool.
	if n := w.count(`SELECT count(*) FROM audit_logs WHERE action = 'apitoken.write' AND api_token_id = $1 AND tenant_id = 'acme' AND status = 'success' AND ip_address = '127.0.0.1'
		AND details->>'via' = 'mcp' AND details->>'tool' = 'start_guest' AND details->>'entry' = 'vm-power'`, id); n != 1 {
		t.Errorf("%d rows name the tool", n)
	}
	if n := w.count(`SELECT count(*) FROM audit_logs WHERE details->>'via' = 'mcp' AND details->>'tool' <> 'start_guest'`); n != 0 {
		t.Errorf("%d rows name another tool", n)
	}

	// A guest of somebody else is out of reach, as for the route.
	if r := w.use(a, "start_guest", map[string]any{"guest": "c1:qemu:a:101"}); !r.IsError || !strings.HasPrefix(textOf(r), "HTTP 4") || strings.Contains(textOf(r), unsure) || w.one.Guest(101).Status == "running" {
		t.Errorf("the guest of another tenant: %s", textOf(r))
	}

	// When the setting cannot be read, that does not count as on, nor as off.
	apitest.Exec(t, w.Kit, `ALTER TABLE api_token_mcp RENAME TO gone`)
	if _, err := a.CallTool(t.Context(), call("list_guests", nil)); err == nil || !strings.Contains(err.Error(), "Server error") {
		t.Errorf("without the setting: %v", err)
	}
}

type asked struct{ Status, Will, Confirm, Until string }

// question reads the answer of a tool that asks first.
func question(t *testing.T, r *sdk.CallToolResult) (q asked) {
	t.Helper()
	raw, _ := json.Marshal(jsonOf(t, r))
	if _ = json.Unmarshal(raw, &q); q.Status != "confirmation-required" || q.Will == "" || q.Confirm == "" {
		t.Fatalf("no question: %s", textOf(r))
	}
	if until, err := time.Parse(time.RFC3339, q.Until); err != nil || time.Until(until) > 5*time.Minute || time.Until(until) < 4*time.Minute {
		t.Errorf("it holds until %s", q.Until)
	}
	return q
}

func TestConfirm(t *testing.T) {
	w := newWorld(t)
	id, secret := w.token("default", "root", nil, "vms:read", "vms:power", "vms:delete", "vms:snapshot")
	second, other := w.token("default", "root", nil, "vms:read", "vms:power", "vms:delete")
	w.open(id, askDangerous)
	w.open(second, askDangerous)
	a, b := w.agent(secret), w.agent(other)
	db := map[string]any{"guest": "c1:qemu:a:101"}
	also := func(args map[string]any, more ...any) map[string]any {
		args = maps.Clone(args)
		for i := 0; i < len(more); i += 2 {
			args[more[i].(string)] = more[i+1]
		}
		return args
	}
	refused := func(what string, r *sdk.CallToolResult, want string) {
		t.Helper()
		if text := textOf(r); !r.IsError || !strings.HasPrefix(text, "Nothing was done: ") || !strings.Contains(text, want) {
			t.Errorf("%s: %s", what, text)
		}
		if calls := w.one.Changes(); calls != nil {
			t.Fatalf("%s: Proxmox was told %v", what, calls)
		}
	}

	first := w.use(a, "delete_guest", db)
	q := question(t, first)
	if want := `Delete "db" (c1:qemu:a:101), with its disks. This cannot be undone.`; q.Will != want || !strings.HasPrefix(textOf(first), ofOthers+"\n") {
		t.Errorf("asks %s\nwant %s", textOf(first), want)
	}
	if calls := w.one.Changes(); calls != nil || w.count(`SELECT count(*) FROM audit_logs WHERE details->>'via' = 'mcp'`) != 0 {
		t.Errorf("a question changed something: %v", calls)
	}
	stop := question(t, w.use(a, "stop_guest", db))
	if stop.Confirm == q.Confirm || question(t, w.use(a, "delete_guest", db)).Confirm == q.Confirm {
		t.Error("two questions have one confirmation")
	}

	// Anything else than what was asked runs nothing.
	refused("another token", w.use(b, "delete_guest", also(db, "confirm", q.Confirm)), "not for this call")
	refused("another tool", w.use(a, "delete_guest", also(db, "confirm", stop.Confirm)), "not for this call")
	refused("another guest", w.use(a, "delete_guest", map[string]any{"guest": box, "confirm": q.Confirm}), "not for this call")
	refused("made up", w.use(a, "delete_guest", also(db, "confirm", "yes")), "not for this call")
	refused("made up in its form", w.use(a, "delete_guest", also(db, "confirm", "9999999999.a.b.c")), "not for this call")
	refused("altered at its end", w.use(a, "delete_guest", also(db, "confirm", q.Confirm+"x")), "has changed") // that part is about the target
	snapshot := question(t, w.use(a, "delete_snapshot", also(db, "snapshot", "one")))
	refused("another argument", w.use(a, "delete_snapshot", also(db, "snapshot", "two", "confirm", snapshot.Confirm)), "not for this call")

	// The guest is not the one the person was asked about.
	for what, change := range map[string]func(*lab.Guest){
		"a changed guest": func(g *lab.Guest) { g.Config["digest"] = "new" },
		"another name":    func(g *lab.Guest) { g.Config["name"] = "shop" },
	} {
		q := question(t, w.use(a, "delete_guest", db))
		before := w.one.Guest(101)
		w.one.Change(101, change)
		refused(what, w.use(a, "delete_guest", also(db, "confirm", q.Confirm)), "has changed")
		w.one.Put(101, *before)
	}
	// A target that cannot be read gives no question, and so no change.
	gone := map[string]any{"guest": "c1:qemu:a:999"}
	if r := w.use(a, "delete_guest", gone); !r.IsError || !strings.HasPrefix(textOf(r), "HTTP 404: ") {
		t.Errorf("a guest that is not there: %s", textOf(r))
	}

	// Two calls at once delete once.
	answers := make(chan *sdk.CallToolResult, 2)
	for range 2 {
		go func() {
			r, _ := a.CallTool(context.Background(), call("delete_guest", also(db, "confirm", q.Confirm)))
			answers <- r
		}()
	}
	done := 0
	for range 2 {
		if r := <-answers; r != nil && !r.IsError {
			done++
		} else if r == nil || !strings.Contains(textOf(r), "used before") && !strings.HasPrefix(textOf(r), "HTTP 4") {
			t.Errorf("the other call: %+v", r)
		}
	}
	if calls := w.one.Changes(); done != 1 || w.one.Guest(101) != nil || !slices.Equal(calls, []string{"DELETE /nodes/a/qemu/101"}) {
		t.Errorf("%d calls deleted, and Proxmox was told %v", done, calls)
	}
	w.one.Put(101, lab.Guest{Kind: "qemu", Config: map[string]any{"name": "db", "digest": "d101"}})
	refused("used", w.use(a, "delete_guest", also(db, "confirm", q.Confirm)), "used before")
	if n := w.count(`SELECT count(*) FROM audit_logs WHERE action = 'apitoken.write' AND details->>'via' = 'mcp' AND details->>'tool' = 'delete_guest' AND api_token_id = $1`, id); n != 1 {
		t.Errorf("%d rows of the deletion", n)
	}

	// Each refusal is in the audit log, with nothing that the confirmation claims.
	reasons := map[string]int{"not for this call": 6, "the target has changed": 3}
	for reason, want := range reasons {
		if n := w.count(`SELECT count(*) FROM audit_logs WHERE action = 'mcp.refused' AND category = 'api_tokens' AND status = 'failure' AND tenant_id = 'default' AND api_token_id IS NOT NULL
			AND ip_address = '127.0.0.1' AND error_message LIKE '%' || $1 || '%' AND details->>'via' = 'mcp' AND details->>'tool' LIKE 'delete_%'`, reason); n != want {
			t.Errorf("%d rows say %q, want %d", n, reason, want)
		}
	}
	if n := w.count(`SELECT count(*) FROM audit_logs WHERE action = 'mcp.refused' AND (details::text LIKE '%' || $1 || '%' OR details::text LIKE '%9999999999%')`, q.Confirm); n != 0 {
		t.Error("a row repeats a confirmation")
	}
	if n := w.count(`SELECT count(*) FROM scheduler_leases WHERE name LIKE 'mcp-confirm:%' AND expires_at > now()`); n != 1 {
		t.Errorf("%d confirmations count as used", n)
	}
}

// TestConfirmOnTwoServers uses one confirmation on two servers with one database,
// which is what happens while one takes over from the other.
func TestConfirmOnTwoServers(t *testing.T) {
	var deleted atomic.Int32
	both := make(chan struct{}, 2) // so that they begin together
	routes := func(k *api.Kit) {
		k.Path("/api/v1/connections/{id}/guests/{type}/{node}/{vmid}/config", map[string]api.Route{"GET": {Token: guestEntry, Do: func(c *api.Call) error {
			return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"hostname": "box", "digest": "d"}})
		}}})
		k.Path("/api/v1/connections/{id}/guests/{type}/{node}/{vmid}", map[string]api.Route{"DELETE": {Token: "vm-delete", NoAudit: "a test", Do: func(c *api.Call) error {
			deleted.Add(1)
			return c.JSON(http.StatusOK, map[string]any{"success": true})
		}}})
	}
	one := newStand(t, routes)
	two := standOf(t, apitest.On(t, one.DB), routes)
	apitest.Connect(t, one.Kit, "c1", "https://c1.example.test:8006", "x")
	id, secret := one.token("default", "root", nil, "vms:read", "vms:delete")
	one.open(id, askDangerous)
	a, b := one.agent(secret), two.agent(secret)
	for round := range 10 {
		args := map[string]any{"guest": box}
		args["confirm"] = question(t, one.use(a, "delete_guest", args)).Confirm
		answers := make(chan string, 2)
		for _, agent := range []*sdk.ClientSession{a, b} {
			go func() {
				both <- struct{}{}
				for len(both) < 2 {
					time.Sleep(time.Millisecond)
				}
				r, err := agent.CallTool(context.Background(), call("delete_guest", args))
				if err != nil {
					answers <- err.Error()
					return
				}
				answers <- textOf(r)
			}()
		}
		got := []string{<-answers, <-answers}
		<-both
		<-both
		slices.Sort(got)
		if !strings.Contains(got[0], "used before") || got[1] != `{"success":true}` || deleted.Load() != int32(round+1) {
			t.Fatalf("round %d: %q, and %d deletions", round, got, deleted.Load())
		}
	}
}

// TestConfirmEnds lets a confirmation become too old.
func TestConfirmEnds(t *testing.T) {
	w := newWorld(t)
	id, secret := w.token("default", "root", nil, "vms:read", "vms:power")
	w.open(id, askDangerous)
	a := w.agent(secret)
	args := map[string]any{"guest": "c1:qemu:a:100"}
	q := question(t, w.use(a, "stop_guest", args))
	at := time.Now()
	clock = func() time.Time { return at.Add(5*time.Minute + time.Second) }
	t.Cleanup(func() { clock = time.Now })
	args["confirm"] = q.Confirm
	if r := w.use(a, "stop_guest", args); !r.IsError || !strings.Contains(textOf(r), "too old") || w.one.Changes() != nil {
		t.Errorf("too old: %s", textOf(r))
	}
	// The end is signed too.
	_, rest, _ := strings.Cut(q.Confirm, ".")
	args["confirm"] = "99999999999." + rest
	if r := w.use(a, "stop_guest", args); !r.IsError || !strings.Contains(textOf(r), "not for this call") || w.one.Changes() != nil {
		t.Errorf("with a later end: %s", textOf(r))
	}
}

// TestEveryChangeAsks is for people who want to see all of them.
func TestEveryChangeAsks(t *testing.T) {
	w := newWorld(t)
	id, secret := w.token("default", "root", nil, "vms:read", "vms:power", "vms:write", "backups:write")
	w.open(id, askEvery)
	a := w.agent(secret)
	args := map[string]any{"guest": box}
	q := question(t, w.use(a, "start_guest", args))
	if want := `Use start_guest on "box" (` + box + `).`; q.Will != want {
		t.Errorf("asks %q, want %q", q.Will, want)
	}
	q2 := question(t, w.use(a, "change_guest", map[string]any{"guest": box, "cores": 4, "hostname": "a\"b\u200b\n"}))
	if want := `Use change_guest on "box" (` + box + `), with hostname = a'b\u200b\u000a, cores = 4.`; q2.Will != want {
		t.Errorf("asks %q, want %q", q2.Will, want)
	}
	// The scope for backups does not open the configuration, so there is no name.
	q3 := question(t, w.use(a, "back_up_guest", map[string]any{"guest": box, "storage": "vault"}))
	if want := `Use back_up_guest on ` + box + `, with storage = vault.`; q3.Will != want {
		t.Errorf("asks %q, want %q", q3.Will, want)
	}
	if calls := w.one.Changes(); calls != nil {
		t.Fatalf("Proxmox was told %v", calls)
	}
	args["confirm"] = q.Confirm
	if r := w.use(a, "start_guest", args); r.IsError || w.one.Guest(102).Status != "running" {
		t.Errorf("with the confirmation: %s", textOf(r))
	}
}

// TestQuestionsOfOtherRows has rows as features will add them: one that makes
// something and so has no target, and one that types a name again and says what
// it saw.
func TestQuestionsOfOtherRows(t *testing.T) {
	with(t,
		tool{name: "open_thing", entry: "vdc-vnet-create", about: "Open a thing.", plain: done,
			args: []arg{{name: "vdc", at: "id", about: "Where."}, {name: "name", about: "Its name."}, {name: "listeners", is: objects, about: "What it opens.", of: []arg{{name: "port", is: number, about: "The port."}, {name: "key", secret: true, optional: true, about: "A key."}}},
				{name: "from", at: "sources", is: texts, optional: true, missing: "everywhere", about: "Who may come in."}, {name: "password", secret: true, optional: true, about: "A password."}},
			asks: &asks{says: "Open {args.name} with {args.listeners} for {args.from}. It gets a password."}},
		tool{name: "remove_thing", entry: "vdc-vnet-delete", about: "Remove a thing.", plain: done,
			args: []arg{{name: "vdc", at: "id", about: "Where."}, {name: "thing", at: "vnet", about: "Which."}, {name: "way", optional: true, about: "How."}},
			asks: &asks{look: "vdc-vnet-get", with: []string{"way"}, same: []string{"data.id", "data.guest"}, says: `Remove {data.name} from "{data.guest}", {args.way}.`, send: map[string]string{"name": "data.name", "seen": "data.seen"}}})
	for _, r := range tools[len(tools)-2:] {
		if got := r.wrong(tools); got != nil {
			t.Errorf("%s: %q", r.name, got)
		}
	}
	var got []string
	target := `{"data":{"id":"t1","name":"x\u202ey","guest":"web","seen":"s1"}}`
	s := newStand(t, func(k *api.Kit) {
		heard := func(status int, body func() string) func(*api.Call) error {
			return func(c *api.Call) error {
				sent, _ := io.ReadAll(c.R.Body)
				got = append(got, strings.TrimSpace(c.R.Method+" "+c.R.URL.RequestURI()+" "+string(sent)))
				c.W.Header().Set("Content-Type", "application/json")
				c.W.WriteHeader(status)
				_, _ = io.WriteString(c.W, body())
				return nil
			}
		}
		k.Path("/api/v1/vdcs/{id}/vnets", map[string]api.Route{"GET": {Token: "vdc-vnets-list", Do: heard(200, func() string { return `{}` })},
			"POST": {Token: "vdc-vnet-create", NoAudit: "a test", Do: heard(500, func() string { return `{"error":"the password hunter2 is weak","key":"hunter3"}` })}})
		k.Path("/api/v1/vdcs/{id}/vnets/{vnet}", map[string]api.Route{"GET": {Token: "vdc-vnet-get", Do: heard(200, func() string { return target })},
			"DELETE": {Token: "vdc-vnet-delete", NoAudit: "a test", Do: heard(200, func() string { return `{"success":true}` })}})
	})
	id, secret := s.token("default", "root", nil, "network:write")
	s.open(id, askDangerous)
	a := s.agent(secret)

	args := map[string]any{"vdc": "v", "name": "web", "listeners": []any{map[string]any{"port": 443, "key": "hunter3"}}, "password": "hunter2"}
	r := s.use(a, "open_thing", args)
	q := question(t, r)
	if want := `Open web with [{"key":"[redacted]","port":443}] for everywhere. It gets a password.`; q.Will != want || strings.Contains(textOf(r), "hunter") || got != nil {
		t.Errorf("asks %s\nwant %s\nand the routes got %v", textOf(r), want, got)
	}
	args["confirm"] = q.Confirm
	r = s.use(a, "open_thing", args)
	if text := textOf(r); !r.IsError || strings.Contains(text, "hunter") || !strings.Contains(text, "the password [redacted] is weak") || !strings.HasSuffix(text, unsure) {
		t.Errorf("a failure: %s", text)
	}
	if want := []string{`POST /api/v1/vdcs/v/vnets {"listeners":[{"key":"hunter3","port":443}],"name":"web","password":"hunter2"}`}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	delete(args, "confirm")
	args["confirm"] = question(t, s.use(a, "open_thing", args)).Confirm
	args["password"] = "other"
	if r := s.use(a, "open_thing", args); !r.IsError || !strings.Contains(textOf(r), "not for this call") {
		t.Errorf("with another password: %s", textOf(r))
	}

	got = nil
	args = map[string]any{"vdc": "v", "thing": "t", "way": "fast"}
	q = question(t, s.use(a, "remove_thing", args))
	if want := `Remove x\u202ey from "web", fast.`; q.Will != want {
		t.Errorf("asks %q, want %q", q.Will, want)
	}
	args["confirm"] = q.Confirm
	target = strings.Replace(target, `"s1"`, `"s2"`, 1) // says nothing about the target
	if r := s.use(a, "remove_thing", args); r.IsError {
		t.Errorf("removing: %s", textOf(r))
	}
	if want := []string{"GET /api/v1/vdcs/v/vnets/t?way=fast", "GET /api/v1/vdcs/v/vnets/t?way=fast", "DELETE /api/v1/vdcs/v/vnets/t?name=x%E2%80%AEy&seen=s2&way=fast"}; !slices.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if strings.Contains(s.log.String(), "hunter") {
		t.Errorf("the log has a secret: %s", s.log)
	}
	if n := s.count(`SELECT count(*) FROM audit_logs WHERE details::text LIKE '%hunter%' OR error_message LIKE '%hunter%'`); n != 0 {
		t.Errorf("%d rows have a secret", n)
	}
}

// TestQuestionsAboutAChange has rows whose target is read together with what is wanted, so
// that it says what would happen. One route answers in "data" and one does not.
func TestQuestionsAboutAChange(t *testing.T) {
	const change = "vdc-vnet-update" // which has no tool yet
	why := never[change]
	delete(never, change)
	t.Cleanup(func() { never[change] = why })
	aVDC, aThing := arg{name: "vdc", at: "id", about: "Where."}, arg{name: "thing", at: "vnet", about: "Which."}
	more := []arg{aVDC, aThing, {name: "ways", at: "outbound.allowed", is: objects, optional: true, missing: "as before", about: "Who gets through.", of: []arg{{name: "to", about: "Where to."}}},
		{name: "names", is: texts, optional: true, about: "Some names."}, {name: "count", is: number, optional: true, about: "How many."}, {name: "on", is: yesNo, optional: true, about: "Whether."}}
	with(t,
		tool{name: "change_thing", entry: change, about: "Change a thing.", plain: done, args: more,
			asks: &asks{look: "vdc-vnet-get", with: []string{"ways", "names", "count", "on"}, same: []string{"seen"}, send: map[string]string{"seen": "seen"},
				says: `Change "{target.name}" ({target.of.kind|a thing}): {target.says|args.ways}, {args.names}, {args.count}, {args.on}. Before: {target.before}. Notes: {target.note|none}.`}})
	r := tools[len(tools)-1]
	if got := r.wrong(tools); got != nil {
		t.Fatalf("%q", got)
	}
	var got []string
	target := `{"name":"web","says":["the way to b"],"before":[],"seen":"s1"}`
	s := newStand(t, func(k *api.Kit) {
		heard := func(answer func() string) func(*api.Call) error {
			return func(c *api.Call) error {
				sent, _ := io.ReadAll(c.R.Body)
				query, _ := url.QueryUnescape(c.R.URL.RequestURI())
				got = append(got, strings.TrimSpace(c.R.Method+" "+query+" "+string(sent)))
				_, _ = io.WriteString(c.W, answer())
				return nil
			}
		}
		k.Path("/api/v1/vdcs/{id}/vnets/{vnet}", map[string]api.Route{"GET": {Token: "vdc-vnet-get", Do: heard(func() string { return target })},
			"PUT": {Token: change, NoAudit: "a test", Do: heard(func() string { return `{"success":true}` })}})
	})
	id, secret := s.token("default", "root", nil, "network:write")
	s.open(id, askDangerous)
	a := s.agent(secret)

	args := map[string]any{"vdc": "v", "thing": "t", "ways": []any{map[string]any{"to": "a&b"}}, "names": []any{"x", "y z"}, "count": 3, "on": false}
	q := question(t, s.use(a, "change_thing", args))
	if want := `Change "web" (a thing): ["the way to b"], ["x","y z"], 3, no. Before: []. Notes: none.`; q.Will != want {
		t.Errorf("asks %s\nwant %s", q.Will, want)
	}
	args["confirm"] = q.Confirm
	if r := s.use(a, "change_thing", args); r.IsError {
		t.Errorf("with the confirmation: %s", textOf(r))
	}
	look := `GET /api/v1/vdcs/v/vnets/t?count=3&names=["x","y z"]&on=false&outbound.allowed=[{"to":"a\u0026b"}]`
	if want := []string{look, look, `PUT /api/v1/vdcs/v/vnets/t {"count":3,"names":["x","y z"],"on":false,"outbound":{"allowed":[{"to":"a\u0026b"}]},"seen":"s1"}`}; !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// The target says nothing about what was not asked, and about what it does not know the
	// argument itself is shown.
	target = `{"name":"web","seen":"s1"}`
	args = map[string]any{"vdc": "v", "thing": "t"}
	if q := question(t, s.use(a, "change_thing", args)); q.Will != `Change "web" (a thing): as before, not given, not given, not given. Before: ?. Notes: none.` {
		t.Errorf("without arguments it asks %s", q.Will)
	}
	args["ways"] = []any{map[string]any{"to": "c"}}
	q = question(t, s.use(a, "change_thing", args))
	if !strings.Contains(q.Will, `: [{"to":"c"}], `) {
		t.Errorf("it asks %s", q.Will)
	}
	// What the change would do is another thing by now.
	target = strings.Replace(target, "s1", "s2", 1)
	args["confirm"] = q.Confirm
	if r := s.use(a, "change_thing", args); !r.IsError || !strings.Contains(textOf(r), "has changed") {
		t.Errorf("another target: %s", textOf(r))
	}
}
