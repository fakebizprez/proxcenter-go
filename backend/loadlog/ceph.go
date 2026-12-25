package loadlog

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

type cephStatus struct {
	Health struct{ Status string }
	PGMap  *struct {
		Used     float64 `json:"bytes_used"`
		Size     float64 `json:"bytes_total"`
		Read     float64 `json:"read_bytes_sec"` // left out while nothing happens
		Written  float64 `json:"write_bytes_sec"`
		ReadOps  float64 `json:"read_op_per_sec"`
		WriteOps float64 `json:"write_op_per_sec"`
	}
}

// ceph records the Ceph of a cluster. One without Ceph answers with an error,
// and so does one whose Ceph is down: both leave a gap.
func (r *recorder) ceph(ctx context.Context, conn proxmox.Connection, hour time.Time) error {
	v, err := proxmox.Get[cephStatus](ctx, r.kit.Proxmox, conn, "/cluster/ceph/status")
	if err != nil || v.PGMap == nil || v.PGMap.Size == 0 {
		return nil
	}
	unwell := 0
	if v.Health.Status != "HEALTH_OK" {
		unwell = 1
	}
	if _, err := r.kit.DB.Exec(ctx, `INSERT INTO ceph_hours AS h (connection_id, at, readings, used, size, read_sum, written_sum, read_ops_sum, write_ops_sum, unwell)
		SELECT c.id, $2, 1, $3, $4, $5, $6, $7, $8, $9 FROM "Connection" c WHERE c.id = $1
		ON CONFLICT (connection_id, at) DO UPDATE SET readings = h.readings + 1, used = excluded.used, size = excluded.size, read_sum = h.read_sum + excluded.read_sum, written_sum = h.written_sum + excluded.written_sum,
			read_ops_sum = h.read_ops_sum + excluded.read_ops_sum, write_ops_sum = h.write_ops_sum + excluded.write_ops_sum, unwell = h.unwell + excluded.unwell`,
		conn.ID, hour, v.PGMap.Used, v.PGMap.Size, v.PGMap.Read, v.PGMap.Written, v.PGMap.ReadOps, v.PGMap.WriteOps, unwell); err != nil {
		return fmt.Errorf("store the load of the Ceph of %s: %w", conn.ID, err)
	}
	return nil
}

type cephPoint struct {
	At       web.Time `json:"at"`
	Used     float64  `json:"used"` // bytes
	Size     float64  `json:"size"`
	Read     float64  `json:"read"` // bytes per second, on average
	Written  float64  `json:"written"`
	ReadOps  float64  `json:"readOps"` // per second
	WriteOps float64  `json:"writeOps"`
	Unwell   float64  `json:"unwell"` // share of the readings in which Ceph complained
}

// pastCeph tells the load of the Ceph of a cluster hour by hour.
func pastCeph(c *api.Call) error {
	connection := c.R.URL.Query().Get("connection")
	n, err := hours(c, 24)
	if err != nil {
		return err
	}
	if err := c.NotIaaS(); err != nil {
		return err
	}
	if err := c.Can("connection.view", authz.Connection(connection)); err != nil {
		return err
	}
	if _, err := c.PVE(connection); err != nil { // of this tenant
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT at, used, size, read_sum / readings, written_sum / readings, read_ops_sum / readings, write_ops_sum / readings, unwell::float8 / readings
		FROM ceph_hours WHERE connection_id = $1 AND at >= $2 ORDER BY at`, connection, start(n))
	if err != nil {
		return fmt.Errorf("read the load of Ceph: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[cephPoint])
	if err != nil {
		return fmt.Errorf("read the load of Ceph: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": append([]cephPoint{}, found...)})
}
