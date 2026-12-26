// Package vdc has the routes of virtual datacenters (vDCs), the slices of the
// provider's clusters that IaaS tenants use.
package vdc

import (
	"context"
	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// Register adds the routes.
func Register(k *api.Kit) {
	k.Background(func(ctx context.Context) { Sample(ctx, k) })
	k.Path("/api/v1/vdcs", map[string]api.Route{"GET": {Do: new(lister).list, Token: "vdcs-list"}})
	k.Path("/api/v1/vdcs/{id}/usage/history", map[string]api.Route{"GET": {Do: history}})
	k.Path("/api/v1/admin/vdc-usage-history/deleted", map[string]api.Route{"GET": {Do: deletedHistories}})
	k.Path("/api/v1/vdc/moves", map[string]api.Route{"GET": {Do: listMoves, Token: "vdc-moves-list"}})
	k.Path("/api/v1/vdc/moves/{moveId}", map[string]api.Route{"GET": {Do: readMove, Token: "vdc-move-get"}})
}

type data struct {
	Data any `json:"data"`
}
