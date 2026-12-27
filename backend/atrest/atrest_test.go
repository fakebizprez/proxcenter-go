package atrest

import (
	"fmt"
	"log/slog"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// A copy of the database that is played back does not go to work by itself, wherever that
// is, and says so once. The database that it came from goes on as if nothing had been.
func TestCopyRests(t *testing.T) {
	k := apitest.New(t)
	apitest.Connect(t, k, "a", "https://a.example.test:8006", "x")
	apitest.Exec(t, k,
		`INSERT INTO guest_walls (connection_id, vmid, kind, spoofing, state, created_at, updated_at) VALUES ('a', 100, 'qemu', true, 'held', now(), now())`,
		`INSERT INTO balancer_platforms (connection_id, offered, nodes, storage, images, snippets, pool, first_number, most, network, created_at, updated_at) VALUES ('a', true, '{pve1}', 'disks', 'local', 'local', 'pxc-balancers', 9000, 3, '{}', now(), now())`,
		`INSERT INTO public_ip_pools (id, name, connection_id, network, bridge, tag, cidr, gateway, first, last, rest_hours, looked_at, created_at, updated_at) VALUES ('p', 'Main', 'a', 'vmbr1', 'vmbr1', 0, '203.0.113.0/24', '203.0.113.1', '203.0.113.8', '203.0.113.20', 24, now(), now(), now())`)
	start := func(db *pgxpool.Pool, when, setting string, rests bool) {
		t.Helper()
		if err := Start(t.Context(), db, slog.New(slog.DiscardHandler), func(name string) string { return map[string]string{Setting: setting}[name] }); err != nil {
			t.Fatal(when, err)
		}
		var walls, balancers, pools, told bool
		if err := db.QueryRow(t.Context(), `SELECT (SELECT state = 'paused' FROM guest_walls), (SELECT paused FROM balancer_platforms), (SELECT looked_at IS NULL FROM public_ip_pools), EXISTS (SELECT FROM audit_logs WHERE action = 'rest')`).Scan(&walls, &balancers, &pools, &told); err != nil {
			t.Fatal(when, err)
		}
		if walls != rests || balancers != rests || pools != rests || told != rests {
			t.Errorf("%s: walls rest %v, balancers %v, pools %v, the log says so %v, want %v", when, walls, balancers, pools, told, rests)
		}
		// The provider has looked.
		for _, sql := range []string{`UPDATE guest_walls SET state = 'held'`, `UPDATE balancer_platforms SET paused = false`, `UPDATE public_ip_pools SET looked_at = now()`, `DELETE FROM audit_logs WHERE action = 'rest'`} {
			if _, err := db.Exec(t.Context(), sql); err != nil {
				t.Fatal(err)
			}
		}
	}
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(pgtest.Tool(t, name), args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", name, err, out)
		}
	}
	address := func(db *pgxpool.Pool) string {
		c := db.Config().ConnConfig
		return fmt.Sprintf("host=%s port=%d user=%s dbname=%s", c.Host, c.Port, c.User, c.Database)
	}

	start(k.DB, "the first start", "", false)
	start(k.DB, "the next one", "", false)

	file := filepath.Join(t.TempDir(), "copy")
	run("pg_dump", "-Fc", "-f", file, "-d", address(k.DB))
	other := pgtest.Start(t).Create(t, "")
	run("pg_restore", "--no-owner", "-d", address(other), file)
	start(other, "in another database", "", true)
	start(other, "there once more", "", false)
	run("pg_restore", "--no-owner", "--clean", "--if-exists", "-d", address(k.DB), file)
	start(k.DB, "in its own place", "", true)
	start(k.DB, "there once more", "false", false)
	start(k.DB, "with the setting", "true", true)
}
