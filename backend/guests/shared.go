package guests

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// This file has what the packages that make, copy, move and change guests need.

// Networks is what a tenant may name in a network card. Nil allows anything.
type Networks struct{ of *networks }

// AllowedNetworks returns the networks of a tenant on a cluster. It is nil when
// the tenant has no virtual datacenter there.
func AllowedNetworks(c *api.Call, tenant, connection string) (*Networks, error) {
	n, err := allowedNetworks(c, tenant, connection)
	if n == nil || err != nil {
		return nil, err
	}
	return &Networks{n}, nil
}

// Check says why the tenant may not have a network card, or "".
func (n *Networks) Check(card string) string {
	if n == nil {
		return ""
	}
	return n.of.check(card)
}

// WithLimits replaces the speed limits of a disk by those of the policy of its
// storage. Without a policy it returns the line as it is.
func WithLimits(line string, policies map[string]tenant.StoragePolicy) string {
	return withLimits(line, policies)
}

// WriteLimits writes the limits of the storage policies on the disks of a guest
// whose configuration came from elsewhere.
func WriteLimits(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, kind, node, vmid string, policies map[string]tenant.StoragePolicy) error {
	return guest{conn.ID, kind, node, vmid}.writeLimits(ctx, client, conn, policies)
}

// SameBackupServer reports whether the storage of a cluster leads to a Backup
// Server: it has the same address as it is written, or the same certificate.
func SameBackupServer(address, fingerprint string, storage map[string]any) bool {
	return server{BaseURL: address, Fingerprint: fingerprint}.is(storage)
}

// IsGone reports whether Proxmox says that the node does not have a guest.
func IsGone(err error) bool { return isGone(err) }

// Locate returns the node that runs a guest now, or "" when the cluster does
// not have it.
func Locate(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, kind, vmid string) (string, error) {
	return guest{conn.ID, kind, "", vmid}.locate(ctx, client, conn)
}

// LiveCard is a network card of a running guest with its addresses.
type LiveCard struct {
	MAC       string // in capitals
	Addresses []string
}

// Live returns the network cards a running guest has now: its agent says it, or
// Proxmox for a container. It fails when nobody answers, also when the agent is
// not turned on in config, which is the configuration of the guest.
func Live(ctx context.Context, k *api.Kit, conn proxmox.Connection, kind, node, vmid string, config map[string]any) (out []LiveCard, err error) {
	g, a := guest{conn.ID, kind, node, vmid}, inventoryOf(k).agents
	var cards []object
	if kind == "lxc" {
		release, err := a.worker(ctx, g, time.Time{})
		if err != nil {
			return nil, err
		}
		defer release()
		if cards, err = proxmox.Get[[]object](ctx, k.Proxmox, conn, g.path("/interfaces")); err != nil {
			return nil, err
		}
	} else {
		if !hasAgent(config) {
			return nil, errQuiet
		}
		if err := a.result(ctx, k.Proxmox, conn, g, "network-get-interfaces", true, time.Time{}, &cards); err != nil {
			return nil, err
		}
	}
	for _, card := range cards {
		ips, macs := liveAddresses([]object{card})
		if len(macs) == 1 {
			out = append(out, LiveCard{macs[0], ips})
		}
	}
	return out, nil
}

// ShowNotes takes the sealed part out of a description, unless the caller may
// read it on a guest.
func ShowNotes(c *api.Call, kind, node, vmid, conn, description string) (string, error) {
	notes, block := splitNotes(description)
	if block == nil {
		return description, nil
	}
	switch ok, err := allowedOr(guest{conn, kind, node, vmid}.maySeal(c)); {
	case err != nil:
		return "", err
	case ok:
		return description, nil
	}
	return notes, nil
}

// CheckNotes refuses a description that carries something like a sealed part
// that is not a valid one.
func CheckNotes(description string) error {
	notes, _ := splitNotes(description)
	if secureBlock.MatchString(notes) {
		return api.Refuse(http.StatusBadRequest, "description carries a malformed secure notes block")
	}
	return nil
}

// KeepNotes returns the description to write over the one a guest has. A sealed
// part stays when the new text has none. Bringing another takes the right to
// seal, and the key the tenant has now.
func KeepNotes(c *api.Call, kind, node, vmid, conn, now, description string) (string, error) {
	_, old := splitNotes(now)
	_, new := splitNotes(description)
	if new == nil {
		return joinNotes(description, old), nil
	}
	if old != nil && *old == *new {
		return description, nil
	}
	if err := (guest{conn, kind, node, vmid}).maySeal(c); err != nil {
		return "", err
	}
	return description, currentKey(c, *new)
}

// SealedNotes returns the sealed part of a description, or "".
func SealedNotes(description string) string {
	if _, block := splitNotes(description); block != nil {
		return *block
	}
	return ""
}

// currentKey refuses a block that was sealed with a key the tenant no longer
// has: a browser that was unlocked before the passphrase changed still uses it.
func currentKey(c *api.Call, block string) error {
	print, _ := fingerprint(block)
	var proof string
	err := c.DB.QueryRow(c.Context(), `SELECT proof_hash FROM secure_notes_keys WHERE tenant_id = $1`, c.Caller.Tenant).Scan(&proof)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if !strings.HasPrefix(proof, print) {
		return api.Refuse(http.StatusConflict, "key_changed")
	}
	return nil
}

// Tunnels remembers for a moment which version of the migration tunnel the
// nodes have. TooOld tells whether one can take a guest from another.
type Tunnels = remotes

// Tunnel is a target that is too old for the source.
type Tunnel = tunnel

// HighAvailability and Replication are what a guest had before it was prepared
// for a move.
type (
	HighAvailability = haResource
	Replication      = replication
)

// Replications returns the replication jobs of a guest.
func Replications(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, vmid string) ([]Replication, error) {
	return replicationsOf(ctx, client, conn, vmid)
}

// Snapshots returns the names of the snapshots of a guest.
func Snapshots(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, kind, node, vmid string) ([]string, error) {
	return guest{conn.ID, kind, node, vmid}.snapshotNames(ctx, client, conn)
}

// HasSSH reports whether a connection can run commands on its nodes.
func HasSSH(c *api.Call, connection string) (bool, error) { return hasSSH(c, connection) }

// Unreferenced decides whether Proxmox may destroy the disks named after a
// guest that its configuration does not mention. If not, kept names them.
func Unreferenced(c *api.Call, conn proxmox.Connection, kind, node, vmid string) (destroy bool, kept []string) {
	return guest{conn.ID, kind, node, vmid}.unreferenced(c, conn)
}
