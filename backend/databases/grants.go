package databases

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// grant is how much of a platform a virtual datacenter may use. The last three count
// times the instances.
type grant struct {
	Databases int `json:"databases"`
	VCPUs     int `json:"vcpus"`
	MemoryMB  int `json:"memoryMb"`
	StorageGB int `json:"storageGb"`
}

const mostGranted = 1 << 30

var errNoVDC = refuse(http.StatusNotFound, "NOT_FOUND", "There is no such virtual datacenter", nil)

func putGrant(c *api.Call) error {
	var g grant
	if err := read(c, &g); err != nil {
		return err
	}
	for field, n := range map[string]int{"databases": g.Databases, "vcpus": g.VCPUs, "memoryMb": g.MemoryMB, "storageGb": g.StorageGB} {
		if n < 0 || n > mostGranted {
			return wrong(field, "A limit is 0 or more")
		}
	}
	id, vdc := c.Param("id"), c.Param("vdcId")
	if err := c.Tx(func(tx pgx.Tx) error {
		if _, err := find(c.Context(), tx, id, " FOR KEY SHARE OF p"); err != nil {
			return err
		}
		tag, err := tx.Exec(c.Context(), `INSERT INTO database_grants (platform_id, vdc_id, databases, vcpus, memory_mb, storage_gb) SELECT $1, id, $3, $4, $5, $6 FROM vdcs WHERE id = $2
			ON CONFLICT (platform_id, vdc_id) DO UPDATE SET databases = excluded.databases, vcpus = excluded.vcpus, memory_mb = excluded.memory_mb, storage_gb = excluded.storage_gb`,
			id, vdc, g.Databases, g.VCPUs, g.MemoryMB, g.StorageGB)
		if err == nil && tag.RowsAffected() == 0 {
			err = errNoVDC
		}
		return err
	}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{g})
}

func removeGrant(c *api.Call) error {
	id, vdc := c.Param("id"), c.Param("vdcId")
	var spaces []space
	if err := c.Tx(func(tx pgx.Tx) (err error) {
		// Whoever makes a database locks this row, so none is made in between.
		tag, err := tx.Exec(c.Context(), `DELETE FROM database_grants WHERE platform_id = $1 AND vdc_id = $2`, id, vdc)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return refuse(http.StatusNotFound, "NOT_FOUND", "This virtual datacenter may not use the platform", nil)
		}
		if err := unused(c.Context(), tx, id, vdc); err != nil {
			return err
		}
		spaces, err = takeSpaces(c.Context(), tx, id, vdc)
		return err
	}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{map[string]any{"left": sweep(c, spaces)}})
}

// unused refuses while a platform has databases, or the backups of deleted ones, of one
// virtual datacenter or of any.
func unused(ctx context.Context, tx pgx.Tx, platform, vdc string) error {
	rows, err := tx.Query(ctx, `SELECT name || CASE WHEN kept_until IS NULL THEN '' ELSE ' (deleted, its backups are kept)' END FROM databases WHERE platform_id = $1 AND $2 IN ('', vdc_id) ORDER BY name, id`, platform, vdc)
	if err != nil {
		return err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(names) == 0 {
		return err
	}
	return refuse(http.StatusConflict, "IN_USE", "There are still databases: "+strings.Join(names, ", "), map[string]any{"databases": names})
}

// need is what a database takes from a grant. The zero value is that of none.
type need struct{ VCPUs, MemoryMB, StorageGB, Instances int }

var errNoOffer = refuse(http.StatusNotFound, "NOT_FOUND", "There is no such offer", nil)

// reserve makes sure that a database fits into the grant of its virtual datacenter, and
// locks the grant until the transaction ends. So of two requests for the last place one
// waits, and then sees the other's. The caller stores the row in the same transaction.
//
// was is what the database has now. A limit that was lowered since takes nothing away,
// so only what grows is held to it.
func reserve(ctx context.Context, tx pgx.Tx, platform, vdc string, was, want need) error {
	var g, used grant
	err := tx.QueryRow(ctx, `SELECT databases, vcpus, memory_mb, storage_gb FROM database_grants WHERE platform_id = $1 AND vdc_id = $2 FOR UPDATE`, platform, vdc).Scan(&g.Databases, &g.VCPUs, &g.MemoryMB, &g.StorageGB)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNoOffer
	}
	if err != nil {
		return err
	}
	if used, err = usedBy(ctx, tx, platform, vdc); err != nil {
		return err
	}
	fresh := 0
	if was == (need{}) {
		fresh = 1
	}
	for _, l := range []struct {
		name, what          string
		of, used, had, asks int
	}{
		{"databases", "databases", g.Databases, used.Databases, 0, fresh},
		{"vcpus", "processors", g.VCPUs, used.VCPUs, was.VCPUs * was.Instances, want.VCPUs * want.Instances},
		{"memoryMb", "MiB of memory", g.MemoryMB, used.MemoryMB, was.MemoryMB * was.Instances, want.MemoryMB * want.Instances},
		{"storageGb", "GiB of storage", g.StorageGB, used.StorageGB, was.StorageGB * was.Instances, want.StorageGB * want.Instances},
	} {
		if l.asks > l.had && l.used-l.had+l.asks > l.of {
			return refuse(http.StatusConflict, "DATABASE_LIMIT", fmt.Sprintf("This needs %d %s, and of %d there are %d left", l.asks, l.what, l.of, max(0, l.of-l.used+l.had)),
				map[string]any{"limit": l.name, "of": l.of, "used": l.used - l.had, "asked": l.asks})
		}
	}
	return nil
}

// usedBy adds up what the databases of a virtual datacenter take. One of which only the
// backups are left takes nothing.
func usedBy(ctx context.Context, db k8s.Querier, platform, vdc string) (g grant, err error) {
	err = db.QueryRow(ctx, `SELECT count(*), coalesce(sum(vcpus * instances), 0), coalesce(sum(memory_mb * instances), 0), coalesce(sum(storage_gb * instances), 0)
		FROM databases WHERE platform_id = $1 AND vdc_id = $2 AND kept_until IS NULL`, platform, vdc).Scan(&g.Databases, &g.VCPUs, &g.MemoryMB, &g.StorageGB)
	return g, err
}
