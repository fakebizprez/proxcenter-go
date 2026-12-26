// Package k8sinfra is about where a Kubernetes cluster meets Proxmox: what gives
// it storage and load balancers, the user of its storage driver, the volumes on
// Proxmox storage and the virtual machines behind its nodes.
package k8sinfra

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Brick is something ProxCenter installs in a cluster: the storage driver (csi),
// MetalLB (metallb), Kyverno (kyverno) or what serves databases (databases).
type Brick struct {
	Brick     string          `json:"brick"`
	Status    string          `json:"status"` // pending, installing, installed, failed or uninstalling
	Options   json.RawMessage `json:"options"`
	Operation *string         `json:"operationId"`
	Version   *string         `json:"version"`
	Error     *string         `json:"error"`
	By        string          `json:"updatedBy"`
	At        web.Time        `json:"updatedAt"`
}

// Bricks returns what ProxCenter installed, or was asked to install, in a cluster.
// One whose run ended without a word, because the server stopped, has failed.
func Bricks(ctx context.Context, db k8s.Querier, cl *k8s.Row) ([]Brick, error) {
	rows, err := db.Query(ctx, `SELECT b.brick, CASE WHEN o.over THEN 'failed' ELSE b.status END, b.options, b.operation_id, b.version, CASE WHEN o.over THEN r.error ELSE b.error END, b.updated_by, b.updated_at
		FROM k8s_infra_bricks b LEFT JOIN k8s_runs r ON r.id = b.run_id CROSS JOIN LATERAL (SELECT b.status IN ('installing', 'uninstalling') AND r.status IS NOT NULL AND r.status <> 'running' AS over) o
		WHERE b.tenant_id = $1 AND b.cluster_id = $2`, cl.Tenant, cl.ID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Brick])
}
