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
// MetalLB (metallb) or Kyverno (kyverno).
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
func Bricks(ctx context.Context, db k8s.Querier, cl *k8s.Row) ([]Brick, error) {
	rows, err := db.Query(ctx, `SELECT brick, status, options, operation_id, version, error, updated_by, updated_at FROM k8s_infra_bricks WHERE tenant_id = $1 AND cluster_id = $2`, cl.Tenant, cl.ID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Brick])
}
