// Package moves copies guests to another cluster: a machine of a tenant to
// another of its virtual datacenters, and any guest the provider or an MSP
// moves. It follows the copy in the background and then clears the source.
// Ported from legacy/frontend/src/app/api/v1/connections/[id]/guests/[type]/[node]/[vmid]/move-vdc
// and remote-migrate, lib/vdc/move and lib/migration.
//
// A guest must never be lost, and never run twice. So the source is deleted only
// after a copy that Proxmox reports as complete, when the target shows the same
// guest. Whatever is not known keeps the source.
//
// Intended differences from Node:
//
//   - Before Go deletes a source it reads the guest on the target, and compares
//     the board of both. Node deletes whatever has the number by then. After a
//     restart that can be a new guest.
//   - Go removes only the lock of a migration. Node removes any.
//   - When the end of a copy is not seen, Node puts high availability back on the
//     source, which can start the guest there a second time. Go leaves it off.
//   - When the log of a copy that ended with problems cannot be read, Node takes
//     it as failed. Go looks again later. It reads all of a long log, where Node
//     misses the end.
//   - A copy that ended with warnings, or without Proxmox knowing how, is failed
//     for Node, which puts high availability back. Go reads the log for warnings,
//     and otherwise changes nothing and says that the end is not known.
//   - An answer that a proxy gives instead of Proxmox, such as 596, is a lost
//     answer. For Node the copy did not start.
//   - A move that is taken up while it finishes looks whether the source is still
//     there. Node takes it as gone.
//   - A lost answer to the request for a copy is looked up in the task list for
//     every move. Node does so only between virtual datacenters.
//   - A move reserves its part of the target's limits until it ends, and two
//     moves of one guest cannot start at the same time. Node only looks first.
//   - Snapshots, high availability and replication that cannot be read refuse a
//     move. Node takes them as absent.
//   - A disk without a size in the configuration is measured. Node counts nothing
//     for it, nor for memory written as "current=4096".
//   - The virtual datacenter that a machine joins after the provider copied it is
//     looked up before the copy starts, and a failure refuses the copy. Node looks
//     afterwards, when the machine can be gone, and goes on without it.
//   - What to restore after a move must be of the guest itself and needs the right
//     to change high availability and replication, node.manage. Node takes any id.
//   - Both sides ask the orchestrator for its replication jobs when there is one.
//     Go does what Node does without it.
package moves

import (
	"context"
	"errors"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// mover has what the moves of this process share.
type mover struct {
	tunnels guests.Tunnels
	holder  string // the name of this process in the rows of its moves

	mu        sync.Mutex
	following map[string]bool
}

func newMover(k *api.Kit) *mover {
	m := &mover{holder: k.Getenv("PROXCENTER_INSTANCE_ID"), following: map[string]bool{}}
	if m.holder == "" {
		m.holder, _ = os.Hostname()
	}
	return m
}

// Register adds the routes and the job that takes up moves nobody follows.
func Register(k *api.Kit) {
	const path = "/api/v1/connections/{id}/guests/{type}/{node}/{vmid}"
	logged := &audit.Route{Category: "vms", ResourceType: "guest", ResourceTypeParam: "type", ResourceParam: "vmid", Action: "migrate"}
	m := newMover(k)
	k.Path(path+"/move-vdc", map[string]api.Route{"GET": {Do: m.options}, "POST": {Do: m.move, Audit: logged}})
	k.Path(path+"/remote-migrate", map[string]api.Route{"POST": {Do: m.across, Token: "vm-remote-migrate", Audit: logged}})
	k.Background(func(ctx context.Context) { m.reconcile(ctx, k) })
}

type object = map[string]any

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

func coded(status int, code, message string) error {
	return &api.Refusal{Status: status, Body: struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}{message, code}}
}

// change sends a change to Proxmox, once.
func change(c *api.Call, conn proxmox.Connection, method, path string, form proxmox.Form) (string, error) {
	r := proxmox.Request{Method: method, Path: path}
	if form != nil {
		r.Body = form
	}
	data, err := c.Proxmox.PVE(c.Context(), conn, r)
	return strings.Trim(string(data), `"`), err
}

// open loads a connection for the server itself. The caller was checked before.
// Errors shown to the tenant do not name its hosts.
func open(c *api.Call, id, tenant string) (proxmox.Connection, error) {
	conn, err := c.Loader.PVE(c.Context(), proxmox.System(authz.DefaultTenant), id)
	if err == nil && tenant != authz.DefaultTenant {
		conn.HideHosts, err = c.Loader.HiddenHosts(c.Context(), tenant)
	}
	return conn, err
}

// refused reports whether Proxmox answered that it did not do something because
// of the request itself. After any other error it may have done it.
func refused(err error) bool {
	var s *proxmox.StatusError
	return errors.As(err, &s) && s.Status >= 400 && s.Status < 500
}

// gone reports whether Proxmox says that the guest is not on the node.
func gone(err error) bool {
	var s *proxmox.StatusError
	return guests.IsGone(err) || errors.As(err, &s) && s.Status == http.StatusNotFound
}

var idForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// later returns the call for work that goes on after the answer.
func later(c *api.Call) *api.Call {
	own := *c
	own.R = audit.Later(c.R)
	return &own
}

// system returns a call of the server itself.
func system(ctx context.Context, k *api.Kit) *api.Call {
	return &api.Call{Kit: k, R: (&http.Request{Header: http.Header{}}).WithContext(ctx)}
}

func at(node, kind, vmid string) string {
	return "/nodes/" + proxmox.Escape(node) + "/" + kind + "/" + vmid
}
