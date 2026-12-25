package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/migrations"
)

const twoClusters = `WITH c AS (INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "apiTokenEnc", "updatedAt")
	VALUES ('source', 'default', 's', 'vmware', 'https://127.0.0.1:1', 'x', now()), ('other', 'default', 'o', 'vmware', 'https://127.0.0.1:1', 'x', now()), ('target', 'default', 't', 'pve', 'https://127.0.0.1:1', 'x', now()) RETURNING id, type)
	INSERT INTO provider_connections (connection_id) SELECT id FROM c WHERE type = 'pve'`

// quiet is an engine that starts nothing, so that a test sees what it chose.
func quiet(t *testing.T) (*api.Kit, *Engine) {
	k := apitest.New(t)
	e := newEngine(k)
	e.instance, e.ended = "here", true
	t.Cleanup(e.stop)
	apitest.Exec(t, k, twoClusters)
	return k, e
}

type row struct {
	batch, status, node, source, host, owner string
	started, touched                         string // ages in SQL
	idle                                     bool
}

func addJobs(t *testing.T, k *api.Kit, jobs map[string]row) {
	t.Helper()
	or := func(s, usual string) string {
		if s == "" {
			return usual
		}
		return s
	}
	for id, r := range jobs {
		_, err := k.DB.Exec(t.Context(), `INSERT INTO migration_jobs (id, tenant_id, source_connection_id, source_vm_id, target_connection_id, target_node, target_storage, status, batch_id, batch_order, config, owner_instance_id, hold_idle_at, started_at, created_at, updated_at)
			VALUES ($1::text, 'default', $2, $1::text, 'target', $3, 's', $4, nullif($5, ''), ascii($1), jsonb_build_object('vcenterHost', $6::text), nullif($7, ''), CASE WHEN $8 THEN now() END, (now() AT TIME ZONE 'UTC') - $9::interval, (now() AT TIME ZONE 'UTC') - $9::interval, (now() AT TIME ZONE 'UTC') - $10::interval)`,
			id, or(r.source, "source"), or(r.node, "pve1"), or(r.status, "queued"), r.batch, r.host, r.owner, r.idle, or(r.started, "0"), or(r.touched, "0"))
		if err != nil {
			t.Fatal(err)
		}
	}
}

func statuses(t *testing.T, k *api.Kit) string {
	t.Helper()
	var all string
	if err := k.DB.QueryRow(t.Context(), `SELECT coalesce(string_agg(id || ' ' || status, ', ' ORDER BY id COLLATE "C"), '') FROM migration_jobs`).Scan(&all); err != nil {
		t.Fatal(err)
	}
	return all
}

func TestSweep(t *testing.T) {
	k, e := quiet(t)
	addJobs(t, k, map[string]row{
		"a": {status: "transferring", owner: "here", started: "1 hour"},
		"b": {status: "awaiting_cutover", owner: "here", started: "1 hour", idle: true},
		"c": {status: "transferring", owner: "here", started: "-1 hour"}, // started after this server
		"d": {status: "transferring", owner: "there", started: "2 days", touched: "4 minutes"},
		"e": {status: "transferring", owner: "there", started: "2 days", touched: "6 minutes"},
		"f": {status: "transferring", started: "2 days", touched: "6 minutes"},
		"g": {status: "queued", owner: "here", started: "1 hour"},
		"h": {status: "completed", owner: "here", started: "1 hour"},
		"i": {status: "cancelled", owner: "here", started: "1 hour"},
	})
	e.sweep(t.Context(), false)
	if got := statuses(t, k); !strings.HasPrefix(got, "a transferring, b awaiting_cutover, c transferring, d transferring, e failed") {
		t.Errorf("later, only jobs of others end: %s", got)
	}
	e.sweep(t.Context(), true)
	if got, want := statuses(t, k), "a failed, b failed, c transferring, d transferring, e failed, f failed, g queued, h completed, i cancelled"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	// When the first sweep fails, a later one does its work, and leaves out what
	// this server has started since.
	if _, err := k.DB.Exec(t.Context(), `UPDATE migration_jobs SET status = 'transferring' WHERE id IN ('a', 'h')`); err != nil {
		t.Fatal(err)
	}
	gone, stop := context.WithCancel(t.Context())
	stop()
	e.jobs["h"] = newJob(e, "h")
	if e.sweep(gone, true) || !e.sweep(t.Context(), true) {
		t.Error("a sweep does not say whether it worked")
	}
	delete(e.jobs, "h")
	if got := statuses(t, k); !strings.HasPrefix(got, "a failed") || !strings.Contains(got, "h transferring") {
		t.Errorf("after a sweep that failed: %s", got)
	}
	var why, step string
	var idle, ended *time.Time
	if err := k.DB.QueryRow(t.Context(), `SELECT error, current_step, hold_idle_at, completed_at FROM migration_jobs WHERE id = 'b'`).Scan(&why, &step, &idle, &ended); err != nil || why != interrupted || step != "failed" || idle != nil || ended == nil {
		t.Errorf("%v %s %s %v %v", err, why, step, idle, ended)
	}
}

func addBatch(t *testing.T, k *api.Kit, id, status, by string, atOnce int) {
	t.Helper()
	if _, err := k.DB.Exec(t.Context(), `INSERT INTO migration_batches (id, tenant_id, created_by, source_connection_id, target_connection_id, concurrency, status, created_at, updated_at) VALUES ($1, 'default', $2, 'source', 'target', $3, $4, now(), now())`, id, by, atOnce, status); err != nil {
		t.Fatal(err)
	}
}

func TestPump(t *testing.T) {
	for name, one := range map[string]struct {
		atOnce       int
		status, set  string // of the batch, and of the connections
		jobs         map[string]row
		want, become string // the jobs and the batch after it
	}{
		"in order, up to the limit of the batch":     {atOnce: 2, set: `"migrationMaxPerNode" = 5`, jobs: map[string]row{"a": {}, "b": {}, "c": {}}, want: "a pending, b pending, c queued"},
		"one that runs takes a place":                {atOnce: 2, jobs: map[string]row{"a": {status: "transferring"}, "b": {}, "c": {}}, want: "a transferring, b pending, c queued"},
		"one that waits for the operator takes none": {atOnce: 1, jobs: map[string]row{"a": {status: "awaiting_cutover", idle: true}, "b": {}, "c": {}}, want: "a awaiting_cutover, b pending, c queued"},
		"two on a node":                              {atOnce: 9, jobs: map[string]row{"a": {}, "b": {}, "c": {}, "d": {node: "pve2"}}, want: "a pending, b pending, c queued, d pending"},
		"others on the node count too":               {atOnce: 9, set: `"migrationMaxPerNode" = 1`, jobs: map[string]row{"a": {}, "b": {node: "pve2"}, "z": {batch: "none", status: "transferring", source: "other"}}, want: "a queued, b pending, z transferring"},
		"others on the cluster count too":            {atOnce: 9, set: `"migrationMaxParallel" = 2`, jobs: map[string]row{"a": {node: "p1"}, "b": {node: "p2"}, "z": {batch: "none", status: "transferring", source: "other", node: "p3"}}, want: "a pending, b queued, z transferring"},
		"a host of the source":                       {atOnce: 9, set: `"migrationMaxPerSourceHost" = 1`, jobs: map[string]row{"a": {host: "h1"}, "b": {host: "h1"}, "c": {host: "h2"}}, want: "a pending, b queued, c pending"},
		"a batch that rests":                         {atOnce: 9, status: "paused", jobs: map[string]row{"a": {}}, want: "a queued", become: "paused"},
		"a batch that is done":                       {atOnce: 9, jobs: map[string]row{"a": {status: "failed"}, "b": {status: "completed"}}, want: "a failed, b completed", become: "completed"},
	} {
		t.Run(name, func(t *testing.T) {
			k, e := quiet(t)
			if one.set != "" {
				apitest.Exec(t, k, `UPDATE "Connection" SET `+one.set)
			}
			or := func(s, usual string) string {
				if s == "" {
					return usual
				}
				return s
			}
			addBatch(t, k, "b1", or(one.status, "running"), "root", one.atOnce)
			for id, j := range one.jobs {
				if j.batch == "" {
					j.batch = "b1"
				} else {
					j.batch = ""
				}
				one.jobs[id] = j
			}
			addJobs(t, k, one.jobs)
			if err := e.pump(t.Context(), "b1"); err != nil {
				t.Fatal(err)
			}
			if got := statuses(t, k); got != one.want {
				t.Errorf("got  %s\nwant %s", got, one.want)
			}
			var status string
			if err := k.DB.QueryRow(t.Context(), `SELECT status FROM migration_batches`).Scan(&status); err != nil || status != or(one.become, "running") {
				t.Errorf("the batch is %s, %v", status, err)
			}
			var foreign int
			if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM migration_jobs WHERE status = 'pending' AND owner_instance_id IS DISTINCT FROM 'here'`).Scan(&foreign); err != nil || foreign != 0 {
				t.Errorf("%d jobs have no owner, %v", foreign, err)
			}
		})
	}
}

// Two servers that look at once must not start more than the limit allows.
func TestPumpAtOnce(t *testing.T) {
	k, e := quiet(t)
	addBatch(t, k, "b1", "running", "root", 1)
	addJobs(t, k, map[string]row{"a": {batch: "b1"}, "b": {batch: "b1"}, "c": {batch: "b1"}})
	done := make(chan error)
	for range 4 {
		go func() { done <- e.pump(t.Context(), "b1") }()
	}
	for range 4 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if got := statuses(t, k); got != "a pending, b queued, c queued" {
		t.Error(got)
	}
}

func TestPumpWithoutRights(t *testing.T) {
	for name, one := range map[string]struct{ take, want, batch string }{
		"no role any more":   {`DELETE FROM rbac_user_roles`, "a cancelled, b transferring", "cancelled"},
		"a disabled account": {`UPDATE users SET enabled = false`, "a cancelled, b transferring", "cancelled"},
		"no account":         {`UPDATE migration_batches SET created_by = NULL`, "a cancelled, b transferring", "cancelled"},
		"no right to choose the adapter": {`WITH r AS (INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r1', 'R', false, now(), now())),
			p AS (INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r1', id FROM rbac_permissions WHERE name IN ('vm.migrate', 'connection.view')),
			j AS (UPDATE migration_jobs SET config = '{"copyVmk": "vmk1"}' WHERE id = 'a')
			UPDATE rbac_user_roles SET role_id = 'r1'`, "a failed, b transferring", "running"},
	} {
		t.Run(name, func(t *testing.T) {
			k, e := quiet(t)
			apitest.Exec(t, k, `INSERT INTO rbac_permissions (id, name, category, description) SELECT n, n, 'x', '' FROM unnest(ARRAY['vm.migrate', 'connection.view', 'connection.manage']) n ON CONFLICT DO NOTHING`)
			addBatch(t, k, "b1", "running", "root", 5)
			addJobs(t, k, map[string]row{"a": {batch: "b1"}, "b": {batch: "b1", status: "transferring"}})
			apitest.Exec(t, k, one.take)
			if err := e.pump(t.Context(), "b1"); err != nil {
				t.Fatal(err)
			}
			var batch string
			if err := k.DB.QueryRow(t.Context(), `SELECT status FROM migration_batches`).Scan(&batch); err != nil || batch != one.batch {
				t.Errorf("the batch is %s, %v", batch, err)
			}
			if got := statuses(t, k); got != one.want {
				t.Errorf("got  %s\nwant %s", got, one.want)
			}
		})
	}
}

// ready is a job that runs in a test.
func ready(t *testing.T, k *api.Kit, e *Engine) *job {
	addJobs(t, k, map[string]row{"j": {status: "pending", owner: "here"}})
	return newJob(e, "j")
}

func end(t *testing.T, k *api.Kit) (status, why, last string) {
	t.Helper()
	if err := k.DB.QueryRow(t.Context(), `SELECT status, coalesce(error, ''), coalesce(logs->-1->>'msg', '') FROM migration_jobs WHERE id = 'j'`).Scan(&status, &why, &last); err != nil {
		t.Fatal(err)
	}
	return status, why, last
}

// A cancellation that is only on the row, as another server writes it, ends the
// run and stays, whatever step was about to be written.
func TestCancelledOnTheRow(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	j.run(func(j *job) error {
		apitest.Exec(t, k, `UPDATE migration_jobs SET status = 'cancelled' WHERE id = 'j'`)
		err := j.set("transferring", fields{"progress": 50})
		if !errors.Is(err, errCancelled) || j.check() == nil {
			t.Errorf("the run goes on: %v", err)
		}
		j.failed(err)
		return err
	})
	if status, _, last := end(t, k); status != "cancelled" || last != "Migration cancelled" {
		t.Errorf("%s, %s", status, last)
	}
}

func TestCancelledWhileItWaits(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	start := time.Now()
	j.run(func(j *job) error {
		apitest.Exec(t, k, `UPDATE migration_jobs SET status = 'cancelled' WHERE id = 'j'`)
		err := j.sleep(time.Minute)
		if !errors.Is(err, errCancelled) {
			t.Error(err)
		}
		return err
	})
	if time.Since(start) > 30*time.Second {
		t.Error("the cancellation was not noticed")
	}
}

// When the server stops, a run writes nothing: the next start ends the job.
func TestServerStops(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	j.run(func(j *job) error {
		e.stop()
		if err := j.sleep(time.Minute); !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
		if j.failed(errors.New("x")) {
			t.Error("the run undoes its work while commands may still run")
		}
		return j.ctx.Err()
	})
	if status, why, _ := end(t, k); status != "pending" || why != "" {
		t.Errorf("%s, %s", status, why)
	}
}

func TestFailureKeepsSecretsOut(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	j.run(func(j *job) error {
		j.hide("pa'ss\"word")
		j.hide("abc") // too short to look for
		j.hideSession(`vmware_soap_session="s3cret"`)
		j.log(info, "with %s", `vmware_soap_session=s3cret`)
		err := errors.New(`login pa'ss"word and vmware_soap_session="s3cret" abc` + "\x00")
		j.failed(err)
		return err
	})
	var logs string
	if err := k.DB.QueryRow(t.Context(), `SELECT logs::text FROM migration_jobs WHERE id = 'j'`).Scan(&logs); err != nil {
		t.Fatal(err)
	}
	if status, why, _ := end(t, k); status != "failed" || why != "login *** and *** abc" || strings.Contains(logs, "s3cret") {
		t.Errorf("%s, %s, %s", status, why, logs)
	}
}

func TestPanicEndsTheRun(t *testing.T) {
	k, e := quiet(t)
	ready(t, k, e).run(func(*job) error { panic("x") })
	if status, why, _ := end(t, k); status != "failed" || why != "Internal error of the server" {
		t.Errorf("%s, %s", status, why)
	}
}

func TestInTurn(t *testing.T) {
	no, after := errors.New("no"), false
	if err := inTurn(func() error { return nil }, func() error { return no }, func() error { after = true; return nil }); err != no || after {
		t.Errorf("%v, went on: %t", err, after)
	}
}

func TestNumbers(t *testing.T) {
	var n numbers
	free := map[int]bool{100: true, 101: true, 103: true}
	next := func(_ context.Context, from int) (int, error) {
		if from == 0 {
			return 100, nil
		}
		if !free[from] {
			return 0, fmt.Errorf("VM %d already exists", from)
		}
		return from, nil
	}
	take := func(cluster, job string) string {
		id, err := n.reserve(t.Context(), cluster, job, next)
		return fmt.Sprint(id, err)
	}
	got := []string{take("a", "1"), take("a", "2"), take("b", "3"), take("a", "4")}
	n.release("2")
	got = append(got, take("a", "5"))
	if want := "[100 <nil> 101 <nil> 100 <nil> 103 <nil> 101 <nil>]"; fmt.Sprint(got) != want {
		t.Errorf("%v", got)
	}
}

func TestOperatorChoosesRoot(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	all := []root{{1, "/dev/sda2", "Debian"}, {2, "/dev/sdb1", ""}}
	j.run(func(j *job) error {
		go func() {
			for _, choice := range []string{"/dev/sdz", "/dev/sdb1"} {
				time.Sleep(3 * time.Second)
				_, _ = k.DB.Exec(t.Context(), `UPDATE migration_jobs SET root_choice = $1 WHERE id = 'j'`, choice)
			}
		}()
		picked, err := j.askRoot(all)
		if picked != "/dev/sdb1" || err != nil {
			t.Errorf("%s, %v", picked, err)
		}
		return err
	})
	var offered string
	if err := k.DB.QueryRow(t.Context(), `SELECT config->>'v2vRootCandidates' FROM migration_jobs WHERE id = 'j'`).Scan(&offered); err != nil || !strings.Contains(offered, `"/dev/sda2"`) {
		t.Errorf("%s, %v", offered, err)
	}
}

func TestPickKeepsRoom(t *testing.T) {
	b := migrations.Batch{Source: "s", Target: "t"}
	waiting := []slot{{ID: "a", Node: "n1"}, {ID: "b", Node: "n1"}, {ID: "c", Node: "n2"}}
	for _, one := range []struct {
		active  []slot
		inBatch int
		most    limits
		want    string
	}{
		{nil, 0, limits{9, 9, 9, 9}, "a b c"},
		{nil, 0, limits{9, 2, 9, 9}, "a b"},
		{nil, 3, limits{3, 9, 9, 9}, ""},
		{nil, 0, limits{9, 9, 1, 9}, "a c"},
		{[]slot{{Target: "t", Node: "n2"}}, 0, limits{9, 9, 1, 9}, "a"},
		{[]slot{{Target: "x", Source: "s", Node: "n1"}}, 0, limits{9, 9, 1, 2}, "a"},
	} {
		var got []string
		for _, s := range pick(waiting, one.active, one.inBatch, b, one.most) {
			got = append(got, s.ID)
		}
		if strings.Join(got, " ") != one.want {
			t.Errorf("%+v: %v", one, got)
		}
	}
}
