package showback

import (
	"context"
	"testing"
	"time"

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
		if err := j.pass(t.Context(), now); err != nil {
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
