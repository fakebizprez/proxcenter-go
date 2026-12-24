package k8sinfra

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// Role is the role of the driver's user in Proxmox.
const Role = "PxcCsi"

// Identity is who the storage driver of a cluster is in Proxmox. Its token stays
// in the database.
type Identity struct {
	Connection string   `json:"-"`
	Managed    bool     `json:"managed"` // ProxCenter made it
	User       string   `json:"pveUser"`
	Token      string   `json:"tokenId"`
	Storages   []string `json:"storages"`
	VMIDs      []int    `json:"vmids"`
}

// IdentityOf returns the identity of a cluster, or nil when it has none.
func IdentityOf(ctx context.Context, db k8s.Querier, cl *k8s.Row) (*Identity, error) {
	rows, err := db.Query(ctx, `SELECT connection_id, managed, pve_user, token_id, storages, vmids FROM k8s_csi_identities WHERE tenant_id = $1 AND cluster_id = $2`, cl.Tenant, cl.ID)
	if err != nil {
		return nil, err
	}
	id, err := pgx.CollectExactlyOneRow(rows, pgx.RowToAddrOfStructByPos[Identity])
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return id, err
}

// Paths are what the driver has rights on.
func Paths(storages []string, vmids []int) []string {
	var out []string
	for _, s := range storages {
		out = append(out, "/storage/"+s)
	}
	for _, v := range vmids {
		out = append(out, "/vms/"+strconv.Itoa(v))
	}
	return out
}

// GrantCommands are what gives the driver its rights by hand. There are none when
// a word in them is not one of Proxmox, because an administrator runs them as
// root.
func (id Identity) GrantCommands(storages []string, vmids []int) []string {
	out := []string{}
	if !pveUser.MatchString(id.User) || !pveTokenID.MatchString(id.Token) || !strings.HasPrefix(id.Token, id.User+"!") ||
		slices.ContainsFunc(storages, func(s string) bool { return !pveStorage.MatchString(s) }) || slices.ContainsFunc(vmids, func(v int) bool { return v <= 0 }) {
		return out
	}
	for _, p := range Paths(storages, vmids) {
		out = append(out, "pveum acl modify "+p+" --roles "+Role+" --users "+id.User+" --tokens '"+id.Token+"'")
	}
	return out
}
