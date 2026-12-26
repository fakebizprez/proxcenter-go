package showback

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestJob(t *testing.T) {
	k := stage(t)
	a := addresses{held: []Reading{{VDC: "v1", Item: "a", Quantity: 1}}}
	Measure(k, a.meter())
	mine := false
	j := &job{kit: k, take: func(context.Context) (bool, error) { return mine, nil }}
	pass := func(now time.Time) {
		t.Helper()
		if err := errors.Join(j.meters(t.Context(), now), j.others(t.Context(), now)); err != nil {
			t.Fatal(err)
		}
	}
	rows := func() int { return one[int](t, k, `SELECT count(*) FROM meter_hours`) }
	pass(today)
	if n := rows(); n != 0 {
		t.Errorf("%d rows without the lease", n)
	}

	// The hours of the meters are kept as long as the usage history.
	apitest.Exec(t, k, `INSERT INTO settings (key, tenant_id, value) VALUES ('vdc.usageHistory', 'default', '{"retentionDays": 40}')`)
	metered(t, k, "public-ip", "v1", "old", today.AddDate(0, 0, -41).Truncate(time.Hour), today.AddDate(0, 0, -41).Truncate(time.Hour).Add(3*time.Hour), 1)
	metered(t, k, "public-ip", "v1", "kept", today.AddDate(0, 0, -39).Truncate(time.Hour), today.AddDate(0, 0, -39).Truncate(time.Hour).Add(3*time.Hour), 1)
	mine = true
	pass(today)
	if n := rows(); n != 4 { // three that are kept, and what is held now
		t.Errorf("%d rows after the first pass", n)
	}
	metered(t, k, "public-ip", "v1", "old", today.AddDate(0, 0, -41).Truncate(time.Hour), today.AddDate(0, 0, -41).Truncate(time.Hour).Add(3*time.Hour), 1)
	pass(today.Add(59 * time.Minute))
	if n := rows(); n != 8 { // the counter goes on, and the old ones wait for the hour
		t.Errorf("%d rows before the hour is over", n)
	}
	pass(today.Add(time.Hour))
	if n := rows(); n != 5 {
		t.Errorf("%d rows after an hour", n)
	}
}

// silentMail is a mail server that takes connections and never says a word. It tells of
// each one, until end closes them.
func silentMail(t *testing.T) (came <-chan bool, port int, end func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	all, open, ended := make(chan bool, 100), make(chan net.Conn, 100), make(chan bool)
	go func() {
		defer close(ended)
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			open <- conn
			all <- true
		}
	}()
	end = sync.OnceFunc(func() {
		l.Close()
		<-ended
		close(open)
		for conn := range open {
			conn.Close()
		}
	})
	t.Cleanup(end)
	return all, l.Addr().(*net.TCPAddr).Port, end
}

// overBudget has v1 and v2 of acme and v3 of beta, each over its budget.
func overBudget(t *testing.T, k *api.Kit) {
	t.Helper()
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.1}}`, 200)
	show(t, k, "acme", "2026-12")
	show(t, k, "beta", "2026-12")
	for vdc, user := range map[string]string{"v1": "ann", "v2": "ann", "v3": "bob"} {
		usage(t, k, vdc, day(1), day(3), 1, 0, 0, 0, `{}`)
		ask(t, k, user, "PUT", "vdcs/"+vdc+"/costs/budget", `{"amount": 1}`, 200)
	}
}

func TestMetersDoNotWaitForLetters(t *testing.T) {
	k := stage(t)
	overBudget(t, k)
	came, port, end := silentMail(t)
	mailAt(t, k, port)
	reads, now := make(chan bool, 1000), atomic.Int64{}
	m := new(addresses).meter()
	m.Count = func(context.Context) ([]Reading, error) {
		reads <- true
		return []Reading{{VDC: "v1", Item: "a", Quantity: 1}}, nil
	}
	Measure(k, m)
	now.Store(today.UnixNano())
	clock = func() time.Time { return time.Unix(0, now.Load()).UTC() } // stage puts it back

	ctx, stop := context.WithCancel(t.Context())
	j, done := &job{kit: k, take: func(context.Context) (bool, error) { return true, nil }}, make(chan bool)
	go func() {
		defer close(done)
		j.run(ctx, 0, 10*time.Millisecond)
	}()
	wait := func(c <-chan bool, what string) {
		t.Helper()
		select {
		case <-c:
		case <-time.After(10 * time.Second):
			t.Errorf("nothing for ten seconds: %s", what)
		}
	}
	wait(reads, "the first pass of the meter")
	wait(came, "the letter")
	for range 3 {
		now.Add(int64(meterTime))
		wait(reads, "the meter, while the mail server is silent")
	}
	stop()
	end()
	wait(done, "the end of the job")
}

// Each letter would wait for a mail server that lets nobody in, so one try is enough
// for an hour.
func TestSilentMailServer(t *testing.T) {
	k := stage(t)
	overBudget(t, k)
	was := sendTime
	t.Cleanup(func() { sendTime = was })
	sendTime = 200 * time.Millisecond
	came, port, end := silentMail(t)
	mailAt(t, k, port)
	hourlyPass(t, k, today)
	if len(came) != 1 {
		t.Errorf("%d tries in one pass", len(came))
	}
	if n := one[int](t, k, `SELECT count(*) FROM vdc_budgets WHERE problem LIKE '%tried again%' AND warned_level = 0`); n != 3 {
		t.Errorf("%d budgets show the problem", n)
	}
	end()
	letters, port := apitest.MailServer(t)
	mailAt(t, k, port)
	hourlyPass(t, k, today.Add(time.Hour))
	if n := one[int](t, k, `SELECT count(*) FROM vdc_budgets WHERE problem = '' AND warned_level = 100`); n != 3 || len(letters) != 3 {
		t.Errorf("%d letters an hour later, and %d budgets know of it", len(letters), n)
	}
}

// Another process can get the lease while this one works, so it is taken again before
// each vDC.
func TestLeaseIsTakenAgain(t *testing.T) {
	k := stage(t)
	overBudget(t, k)
	letters, port := apitest.MailServer(t)
	mailAt(t, k, port)
	november := day(1).AddDate(0, -1, 0)
	for _, vdc := range []string{"v1", "v2", "v3"} {
		usage(t, k, vdc, november, day(1), 1, 0, 0, 0, `{}`)
	}
	show(t, k, "acme", "2026-11")
	show(t, k, "beta", "2026-11")
	// The lease goes to somebody else after so many times.
	work := func(times int) (closed, sent int) {
		t.Helper()
		j := &job{kit: k, take: func(context.Context) (bool, error) { times--; return times >= 0, nil }}
		if err := j.others(t.Context(), today); err != nil {
			t.Fatal(err)
		}
		return one[int](t, k, `SELECT count(*) FROM cost_months`), one[int](t, k, `SELECT count(*) FROM vdc_budgets WHERE warned_level > 0`)
	}
	for _, tt := range []struct{ times, closed, sent int }{{0, 0, 0}, {1, 0, 0}, {2, 1, 0}, {4, 3, 1}} { // one for the pass, and one for each vDC
		if closed, sent := work(tt.times); closed != tt.closed || sent != tt.sent {
			t.Errorf("with the lease for %d times: %d months and %d letters, want %d and %d", tt.times, closed, sent, tt.closed, tt.sent)
		}
	}
	if len(letters) != 1 {
		t.Errorf("%d letters", len(letters))
	}
}
