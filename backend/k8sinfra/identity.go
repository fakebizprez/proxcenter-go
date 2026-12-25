package k8sinfra

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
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

// Users is how the users begin that ProxCenter makes for drivers.
const Users = "pxc-csi-"

// clean reports whether the identity has only words of Proxmox, so that they may
// go into a command.
func (id Identity) clean() bool {
	return pveUser.MatchString(id.User) && pveTokenID.MatchString(id.Token) && strings.HasPrefix(id.Token, id.User+"!") &&
		!slices.ContainsFunc(id.Storages, func(s string) bool { return !pveStorage.MatchString(s) }) && !slices.ContainsFunc(id.VMIDs, func(v int) bool { return v <= 0 })
}

// revokeCommands take the rights away by hand.
func (id Identity) revokeCommands() (out []string) {
	if id.clean() {
		for _, p := range Paths(id.Storages, id.VMIDs) {
			out = append(out, "pveum acl delete "+p+" --roles "+Role+" --users "+id.User+" --tokens '"+id.Token+"'")
		}
	}
	return out
}

// RemoveCommands are what removes the identity by hand. There are none when a word
// in them is not one of Proxmox.
func (id Identity) RemoveCommands() []string {
	if !id.clean() {
		return nil
	}
	return append(id.revokeCommands(), "pveum user delete "+id.User)
}

// Remove takes the rights of the driver away, then its user, and then the role
// when nobody else has it. It returns what is left, with the commands for it, and
// touches no user that ProxCenter did not make.
func (id Identity) Remove(ctx context.Context, client *proxmox.Client, conn proxmox.Connection) (left, commands []string) {
	if !strings.HasPrefix(id.User, Users) || !pveUser.MatchString(id.User) {
		return []string{"user " + id.User}, id.RemoveCommands()
	}
	send := func(r proxmox.Request) error {
		_, err := client.PVE(ctx, conn, r)
		return err
	}
	revoked := true
	for _, path := range Paths(id.Storages, id.VMIDs) {
		// Proxmox drops the rights of a user with the user, but not those of its token.
		if send(proxmox.Request{Method: http.MethodPut, Path: "/access/acl", Body: proxmox.Form{{"path", path}, {"roles", Role}, {"users", id.User}, {"tokens", id.Token}, {"delete", "1"}}}) != nil {
			left, revoked = append(left, "acl "+id.Token), false
			break
		}
	}
	if send(proxmox.Request{Method: http.MethodDelete, Path: "/access/users/" + proxmox.Escape(id.User)}) != nil {
		left = append(left, "user "+id.User)
		if revoked {
			return left, []string{"pveum user delete " + id.User}
		}
		return left, id.RemoveCommands()
	}
	if !revoked {
		commands = id.revokeCommands()
	}
	acl, err := proxmox.Get[[]map[string]any](ctx, client, conn, "/access/acl")
	if err == nil && acl != nil && !slices.ContainsFunc(acl, func(a map[string]any) bool { return a["roleid"] == Role }) {
		_ = send(proxmox.Request{Method: http.MethodDelete, Path: "/access/roles/" + Role}) // one that stays does no harm
	}
	return left, commands
}
