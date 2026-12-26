package migrate_test

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/migrate"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

func files(all ...string) fstest.MapFS {
	out := fstest.MapFS{}
	for i := 0; i < len(all); i += 2 {
		out[all[i]+".sql"] = &fstest.MapFile{Data: []byte(all[i+1])}
	}
	return out
}

func names(t *testing.T, db *pgxpool.Pool) (all string) {
	t.Helper()
	if err := db.QueryRow(t.Context(), `SELECT coalesce(string_agg(name, ' ' ORDER BY name), '') FROM schema_migrations`).Scan(&all); err != nil {
		t.Fatal(err)
	}
	return all
}

var quiet = slog.New(slog.DiscardHandler)

func TestApply(t *testing.T) {
	db := pgtest.Start(t).Create(t, "")
	ctx := t.Context()
	one := []string{"1_a", `CREATE TABLE a (n INT); INSERT INTO a VALUES (1);`, "2_b", `INSERT INTO a VALUES (2);`}
	// Servers that start together do each migration once.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := migrate.Apply(ctx, db, quiet, files(one...)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	sum := func() (n int) {
		if err := db.QueryRow(ctx, `SELECT sum(n) FROM a`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got := names(t, db); got != "1_a 2_b" || sum() != 3 {
		t.Errorf("%s, %d", got, sum())
	}
	// One that fails leaves nothing, and stops the ones after it.
	bad := append(one, "3_c", `INSERT INTO a VALUES (10); SELECT nothing FROM nowhere;`, "4_d", `INSERT INTO a VALUES (20);`)
	if err := migrate.Apply(ctx, db, quiet, files(bad...)); err == nil || !strings.Contains(err.Error(), "3_c") || sum() != 3 || names(t, db) != "1_a 2_b" {
		t.Errorf("%v, %d", err, sum())
	}
	if err := migrate.Apply(ctx, db, quiet, files(append(one, "3_c", `INSERT INTO a VALUES (4);`)...)); err != nil || sum() != 7 {
		t.Errorf("%v, %d", err, sum())
	}
	// An older program must not work on it.
	if err := migrate.Apply(ctx, db, quiet, files(one...)); err == nil || !strings.Contains(err.Error(), "newer version of ProxCenter (3_c)") {
		t.Error(err)
	}
}

// A copy that was restored over a database that is newer leaves the tables that came
// since, and the list of migrations from before.
func TestSaysThatTwoFormsAreMixed(t *testing.T) {
	db := pgtest.Start(t).Create(t, "")
	for _, later := range []string{`CREATE TABLE b (n INT);`, `ALTER TABLE a ADD COLUMN m INT;`, `CREATE TYPE c AS ENUM ('x');`, `ALTER TABLE a ADD CONSTRAINT d CHECK (n > 0);`} {
		all := files("1_a", `CREATE TABLE a (n INT);`, "2_b", later)
		if _, err := db.Exec(t.Context(), `DROP TABLE IF EXISTS a, b, schema_migrations`); err != nil {
			t.Fatal(err)
		}
		if err := migrate.Apply(t.Context(), db, quiet, all); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(t.Context(), `DELETE FROM schema_migrations WHERE name = '2_b'`); err != nil {
			t.Fatal(err)
		}
		err := migrate.Apply(t.Context(), db, quiet, all)
		if err == nil || !strings.Contains(err.Error(), "2_b") || !strings.Contains(err.Error(), "restored over a newer one") || !strings.Contains(err.Error(), "docs/install.md") || names(t, db) != "1_a" {
			t.Errorf("%s: %v", later, err)
		}
	}
}

func TestTakesOverFromPrisma(t *testing.T) {
	db := pgtest.Start(t).Create(t, "")
	exec := func(sql string) {
		t.Helper()
		if _, err := db.Exec(context.Background(), sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE a (n INT)`)
	exec(`CREATE TABLE _prisma_migrations (migration_name TEXT, finished_at TIMESTAMPTZ, rolled_back_at TIMESTAMPTZ)`)
	exec(`INSERT INTO _prisma_migrations VALUES ('1_a', now(), NULL), ('2_b', NULL, now()), ('2_b', NULL, NULL)`)
	all := files("1_a", `CREATE TABLE a (n INT);`, "2_b", `CREATE TABLE b (n INT);`, "3_c", `CREATE TABLE c (n INT);`)
	if err := migrate.Apply(t.Context(), db, quiet, all); err == nil || !strings.Contains(err.Error(), "did not finish the migration 2_b") {
		t.Errorf("a broken database: %v", err)
	}
	exec(`UPDATE _prisma_migrations SET finished_at = now() WHERE rolled_back_at IS NULL`)
	exec(`CREATE TABLE b (n INT)`)
	if err := migrate.Apply(t.Context(), db, quiet, all); err != nil || names(t, db) != "1_a 2_b 3_c" {
		t.Errorf("%v: %s", err, names(t, db))
	}
}
