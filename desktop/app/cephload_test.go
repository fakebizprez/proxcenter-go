package app

import "testing"

func TestCephLoad(t *testing.T) {
	w, _, _, cluster, db := adaDB(t)
	if _, err := db.Exec(t.Context(), `INSERT INTO ceph_hours SELECT $1, date_trunc('hour', now() AT TIME ZONE 'UTC') - n * interval '1 hour', 12,
		(60 - n) * 1e12, 100e12, 12 * (5e8 + 3e8 * sin(n)), 12 * (2e8 + 1e8 * cos(n)), 12 * (4000 + 2000 * sin(n)), 12 * 900, CASE WHEN n = 3 THEN 6 ELSE 0 END FROM generate_series(0, 23) n`, cluster); err != nil {
		t.Fatal(err)
	}
	w.click("Ceph")
	w.exactly("Load") // and not Load balancers
	w.click("Load")
	w.until("Ceph complained in 0.5 hours of this time.", true)
	w.until("Read operations, and write operations in grey", true)
	w.picture("ceph-load")
}
