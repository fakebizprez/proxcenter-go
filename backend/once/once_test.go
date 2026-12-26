package once_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/once"
)

func store(k *api.Kit) *once.Store {
	return &once.Store{DB: k.DB, Keys: k.Keys, Log: k.Log, Getenv: k.Getenv}
}

// ask is a creation of guest 105 by a user.
func ask(change ...func(*once.Request)) once.Request {
	q := once.Request{
		Caller: once.Caller{Tenant: "default", Kind: "session", ID: "root"}, Key: "the-first-key", Route: "POST /guests/{node}",
		Method: "POST", Path: "/guests/pve1", Body: []byte(`{"vmid":105,"password":"hunter2"}`),
		Makes: once.Thing{Kind: "guest", ID: "105", Name: "web-1", Connection: "c1", Node: "pve1"},
	}
	for _, f := range change {
		f(&q)
	}
	return q
}

func begin(t *testing.T, s *once.Store, q once.Request) (*once.Work, *once.Earlier) {
	t.Helper()
	work, earlier, err := s.Begin(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	if (work == nil) == (earlier == nil) {
		t.Fatalf("both or neither: %v %v", work, earlier)
	}
	return work, earlier
}

// is checks what a request finds when it is sent again.
func is(t *testing.T, s *once.Store, q once.Request, want once.State) once.Earlier {
	t.Helper()
	work, earlier := begin(t, s, q)
	if work != nil {
		work.End(http.StatusBadRequest, nil)
		t.Fatalf("it would run again, want %q", want)
	}
	if earlier.State != want {
		t.Fatalf("it is %q, want %q", earlier.State, want)
	}
	return *earlier
}

func text(t *testing.T, k *api.Kit, sql string) (s string) {
	t.Helper()
	if err := k.DB.QueryRow(t.Context(), sql).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// Of many requests with one key one runs, also with two servers.
func TestOneWins(t *testing.T) {
	k := apitest.New(t)
	stores := []*once.Store{store(k), store(k)}
	for _, free := range []bool{false, true} { // with a row that ran out in the way
		if free {
			apitest.Exec(t, k, `UPDATE once_requests SET expires_at = now() AT TIME ZONE 'UTC' - interval '1 second'`)
		}
		var ran, waited atomic.Int32
		var all sync.WaitGroup
		for i := range 16 {
			all.Go(func() {
				work, earlier, err := stores[i%2].Begin(t.Context(), ask())
				switch {
				case err != nil:
					t.Error(err)
				case work != nil:
					ran.Add(1)
				case earlier.State == once.Running:
					waited.Add(1)
				}
			})
		}
		all.Wait()
		if ran.Load() != 1 || waited.Load() != 15 {
			t.Errorf("%d ran and %d were told to wait", ran.Load(), waited.Load())
		}
	}
}

func TestReplay(t *testing.T) {
	k := apitest.New(t)
	s := store(k)
	work, _ := begin(t, s, ask())
	is(t, s, ask(), once.Running)
	work.End(http.StatusCreated, []byte(`{"data":"UPID:secret-task"}`))
	again := is(t, s, ask(), once.Done)
	if again.Status != http.StatusCreated || string(again.Answer) != `{"data":"UPID:secret-task"}` || again.Made != ask().Makes {
		t.Errorf("the answer of then is %+v", again)
	}
	row := text(t, k, `SELECT row_to_json(o)::text FROM once_requests o`)
	for _, clear := range []string{"hunter2", "secret-task", "root", "the-first-key"} {
		if strings.Contains(row, clear) {
			t.Errorf("the row shows %q: %s", clear, row)
		}
	}

	// Anything else with this key is another request, and says what the first
	// one was about.
	for name, f := range map[string]func(*once.Request){
		"method":            func(q *once.Request) { q.Method = "PUT" },
		"path":              func(q *once.Request) { q.Path = "/guests/pve2" },
		"query":             func(q *once.Request) { q.Query = "a=1" },
		"body":              func(q *once.Request) { q.Body = []byte(`{"vmid":106,"password":"hunter2"}`) },
		"a part that moved": func(q *once.Request) { q.Path, q.Query = "/guests", "/pve1" },
	} {
		if e := is(t, s, ask(f), once.Other); e.Made.ID != "105" || e.Answer != nil {
			t.Errorf("another %s: %+v", name, e)
		}
	}
	// A key belongs to who made it.
	for name, f := range map[string]func(*once.Request){
		"tenant": func(q *once.Request) { q.Caller.Tenant = "acme" },
		"user":   func(q *once.Request) { q.Caller.ID = "ann" },
		"kind":   func(q *once.Request) { q.Caller.Kind = "token" },
		"key":    func(q *once.Request) { q.Key = "k2" },
	} {
		if work, _ := begin(t, s, ask(f)); work == nil {
			t.Errorf("the key of another %s is taken", name)
		}
	}

	// An answer that cannot be opened any more is not made up.
	apitest.Exec(t, k, `UPDATE once_requests SET answer_enc = 'x' WHERE state = 'done'`)
	is(t, s, ask(), once.NoAnswer)
	for key, size := range map[string]int{"long": once.MaxAnswer + 1, "none": 0} {
		q := ask(func(q *once.Request) { q.Key = key })
		work, _ = begin(t, s, q)
		work.End(http.StatusOK, make([]byte, size))
		is(t, s, q, once.NoAnswer)
	}
}

// What the route changed decides what becomes of the key.
func TestEnds(t *testing.T) {
	k := apitest.New(t)
	s := store(k)
	for name, tt := range map[string]struct {
		do   func(context.Context)
		free bool
	}{
		"nothing was changed":     {func(context.Context) {}, true},
		"something was changed":   {once.Changed, false},
		"all of it was put back":  {func(ctx context.Context) { once.Changed(ctx); once.PutBack(ctx) }, true},
		"something came after it": {func(ctx context.Context) { once.PutBack(ctx); once.Changed(ctx) }, false},
	} {
		q := ask(func(q *once.Request) { q.Key = strings.ReplaceAll(name, " ", "-") })
		work, _ := begin(t, s, q)
		ctx := work.Context(t.Context())
		tt.do(ctx)
		if known := work.End(http.StatusInternalServerError, []byte(`{"error":"full"}`)); known != tt.free {
			t.Errorf("%s: the end is known: %v", name, known)
		}
		once.Changed(ctx) // the work goes on in the background: that is not about the key
		if tt.free {
			if work, _ := begin(t, s, q); work == nil {
				t.Errorf("%s: the key is not free", name)
			}
			continue
		}
		is(t, s, q, once.Unknown)
		if got := text(t, k, `SELECT problem FROM once_requests WHERE state = 'unknown'`); got != "full" {
			t.Errorf("%s: the problem is %q", name, got)
		}
		apitest.Exec(t, k, `DELETE FROM once_requests`)
	}
	// An error may have words of any length from anywhere.
	long := ask(func(q *once.Request) { q.Key = "long" })
	work, _ := begin(t, s, long)
	once.Changed(work.Context(t.Context()))
	work.End(http.StatusBadGateway, []byte(`{"error":"a\u0000\n`+strings.Repeat("ä", 5000)+`"}`))
	is(t, s, long, once.Unknown)
	if got := text(t, k, `SELECT problem FROM once_requests WHERE state = 'unknown'`); got != "a"+strings.Repeat("ä", 499) {
		t.Errorf("the problem has %d characters: %.20q", len([]rune(got)), got)
	}
	// A crash says nothing about what was done.
	work, _ = begin(t, s, ask())
	work.Broke()
	is(t, s, ask(), once.Unknown)
	// A success counts as one whatever else happened.
	work, _ = begin(t, s, ask(func(q *once.Request) { q.Key = "k3" }))
	once.Changed(work.Context(t.Context()))
	if !work.End(http.StatusOK, []byte(`{}`)) {
		t.Error("a success is not known")
	}
	is(t, s, ask(func(q *once.Request) { q.Key = "k3" }), once.Done)
	// Without a key nobody listens.
	once.Changed(t.Context())
	once.PutBack(t.Context())
}

// A server that stopped leaves a row that nobody works on.
func TestDeadServer(t *testing.T) {
	k := apitest.New(t)
	s := store(k)
	work, _ := begin(t, s, ask())
	quiet := func(minutes string) {
		apitest.Exec(t, k, `UPDATE once_requests SET beat = now() AT TIME ZONE 'UTC' - interval '`+minutes+` minutes'`)
	}
	quiet("1")
	is(t, s, ask(), once.Running)
	quiet("3")
	is(t, store(k), ask(), once.Unknown)
	if got := text(t, k, `SELECT state FROM once_requests`); got != "running" {
		t.Errorf("reading stored the state %q", got)
	}
	// It was only slow.
	work.End(http.StatusOK, []byte(`{}`))
	is(t, s, ask(), once.Done)
}

// A request that takes long goes on saying that it runs until it ends, also when
// its client has left. Otherwise another one with its key would hear that nobody
// knows, and to look and take a new key.
func TestBeat(t *testing.T) {
	k := apitest.New(t)
	s := store(k)
	s.Beat = 20 * time.Millisecond
	ctx, leave := context.WithCancel(t.Context())
	work, _, err := s.Begin(ctx, ask())
	if err != nil {
		t.Fatal(err)
	}
	leave()
	age := func() {
		apitest.Exec(t, k, `UPDATE once_requests SET beat = now() AT TIME ZONE 'UTC' - interval '3 minutes'`)
	}
	young := func() bool {
		return text(t, k, `SELECT (beat > now() AT TIME ZONE 'UTC' - interval '1 minute')::text FROM once_requests`) == "true"
	}
	for range 3 {
		age()
		for wait := time.Now(); !young(); time.Sleep(5 * time.Millisecond) {
			if time.Since(wait) > 10*time.Second {
				t.Fatal("nobody says that the request goes on")
			}
		}
		is(t, s, ask(), once.Running)
	}
	work.End(http.StatusOK, []byte(`{}`))
	age()
	time.Sleep(10 * s.Beat)
	if young() {
		t.Error("it goes on saying so after its end")
	}
}

// A retry that cannot be stored takes nothing away from the first request.
// Otherwise the next one would make a second guest.
func TestRetryNotStored(t *testing.T) {
	k := apitest.New(t)
	s := store(k)
	apitest.Exec(t, k, `CREATE FUNCTION no() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''full''; END'`)
	retry := func(want once.State) {
		t.Helper()
		apitest.Exec(t, k, `CREATE TRIGGER no BEFORE INSERT ON once_requests FOR EACH ROW EXECUTE FUNCTION no()`)
		if work, earlier, err := s.Begin(t.Context(), ask()); err == nil {
			t.Errorf("it was stored: %v %v", work, earlier)
		}
		apitest.Exec(t, k, `DROP TRIGGER no ON once_requests`)
		is(t, s, ask(), want)
	}
	work, _ := begin(t, s, ask())
	retry(once.Running)
	work.End(http.StatusOK, []byte(`{}`))
	retry(once.Done)
}

// deaf is a connection to the database that breaks after an insert was done and
// before its answer arrives.
type deaf struct {
	net.Conn
	prepared, sent bool
}

func (d *deaf) Write(b []byte) (int, error) {
	d.sent = d.prepared // the values go out once the statement is known
	d.prepared = d.prepared || bytes.Contains(b, []byte("INSERT INTO once_requests"))
	return d.Conn.Write(b)
}

func (d *deaf) Read(b []byte) (int, error) {
	n, err := d.Conn.Read(b)
	if d.sent {
		_ = d.Conn.Close()
		return 0, io.ErrUnexpectedEOF
	}
	return n, err
}

// A row may be stored although nobody hears of it. Nothing is done then, so the
// key is free.
func TestLostInsert(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k, `CREATE TABLE stored (id text)`, `CREATE FUNCTION note() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN INSERT INTO stored VALUES (NEW.id); RETURN NULL; END'`,
		`CREATE TRIGGER note AFTER INSERT ON once_requests FOR EACH ROW EXECUTE FUNCTION note()`)
	config := k.DB.Config()
	config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := new(net.Dialer).DialContext(ctx, network, address)
		return &deaf{Conn: conn}, err
	}
	db, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := store(k)
	s.DB = db
	if work, earlier, err := s.Begin(t.Context(), ask()); err == nil {
		t.Fatalf("the answer arrived: %v %v", work, earlier)
	}
	if got := text(t, k, `SELECT count(*)::text FROM stored`); got != "1" {
		t.Fatalf("%s rows were stored, so this proves nothing", got)
	}
	if work, _ := begin(t, store(k), ask()); work == nil {
		t.Error("the key is taken by a request that never ran")
	}
}

func TestExpired(t *testing.T) {
	k := apitest.New(t)
	s := store(k)
	lasts := func(state string) string {
		t.Helper()
		return text(t, k, `SELECT round(extract(epoch FROM expires_at - now() AT TIME ZONE 'UTC') / 3600)::text FROM once_requests WHERE state = '`+state+`'`)
	}
	first, _ := begin(t, s, ask())
	if got := lasts("running"); got != "168" {
		t.Errorf("a request at work is kept for %s hours", got)
	}
	first.End(http.StatusOK, []byte(`{"n":1}`))
	if got := lasts("done"); got != "24" {
		t.Errorf("an answer is kept for %s hours", got)
	}
	apitest.Exec(t, k, `UPDATE once_requests SET expires_at = now() AT TIME ZONE 'UTC' - interval '1 second'`)
	second, earlier := begin(t, s, ask(func(q *once.Request) { q.Body = []byte(`{"vmid":106}`); q.Makes.ID = "106" }))
	if earlier != nil {
		t.Fatalf("a row that ran out still counts: %+v", earlier)
	}
	first.End(http.StatusOK, []byte(`{"n":1}`)) // the row is no longer its own
	if e := is(t, s, ask(func(q *once.Request) { q.Body = []byte(`{"vmid":106}`) }), once.Running); e.Made.ID != "106" || e.Answer != nil {
		t.Errorf("the new request shows the old one: %+v", e)
	}
	once.Changed(second.Context(t.Context()))
	second.End(http.StatusBadGateway, []byte(`{"error":"lost"}`))
	if got := lasts("unknown"); got != "168" {
		t.Errorf("a request whose end nobody knows is kept for %s hours", got)
	}
}

// The route goes on when the client leaves, and its end does not wait for the next
// beat.
func TestLeaving(t *testing.T) {
	k := apitest.New(t)
	s := store(k)
	ctx, leave := context.WithCancel(t.Context())
	work, _, err := s.Begin(ctx, ask())
	if err != nil {
		t.Fatal(err)
	}
	inside := work.Context(ctx)
	leave()
	if inside.Err() != nil {
		t.Error("the route ends when the client leaves")
	}
	done := make(chan struct{})
	go func() { work.End(http.StatusOK, []byte(`{}`)); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the end waits")
	}
	is(t, s, ask(), once.Done)
}

func TestKey(t *testing.T) {
	long := strings.Repeat("x", 255)
	for sent, want := range map[string]string{"abc": "abc", `"abc"`: "abc", " abc ": "abc", long: long, `"` + long + `"`: long, "a,b;c=1": "a,b;c=1"} {
		if got, err := once.Key(http.Header{once.Header: {sent}}); err != nil || got != want {
			t.Errorf("%q: %q, %v", sent, got, err)
		}
	}
	for _, sent := range [][]string{{""}, {" "}, {`""`}, {`"`}, {"a b"}, {"a\tb"}, {"é"}, {"a\x7f"}, {long + "x"}, {`"a`}, {`a"b`}, {`"a","b"`}, {`"a";p=1`}, {`a\b`}, {"a", "a"}, {"a", "b"}} {
		if got, err := once.Key(http.Header{once.Header: sent}); err == nil {
			t.Errorf("%q is taken as %q", sent, got)
		}
	}
}

// What a request names is shown and stored, so it stays short and plain.
func TestThing(t *testing.T) {
	k := apitest.New(t)
	s := store(k)
	q := ask(func(q *once.Request) {
		q.Makes = once.Thing{Kind: "guest", ID: "1\x00\n5", Name: strings.Repeat("ä", 5000), Node: "\xff"}
	})
	begin(t, s, q)
	if e := is(t, s, q, once.Running); e.Made.ID != "15" || e.Made.Name != strings.Repeat("ä", 200) {
		t.Errorf("%+v", e.Made)
	}
	for want, thing := range map[string]once.Thing{
		"guest 105": {Kind: "guest", ID: "105", Name: "web"}, `guest "web"`: {Kind: "guest", Name: "web"}, "the guest": {Kind: "guest"},
	} {
		if got := thing.String(); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
