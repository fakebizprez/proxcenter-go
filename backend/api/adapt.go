package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Clusters answers what backend/tenant asks of a cluster.
type Clusters struct{ kit *Kit }

// Clusters returns the lookups backend/tenant needs. They run for the server
// itself: what the caller may see is decided with their result.
func (k *Kit) Clusters() Clusters { return Clusters{k} }

func (c Clusters) load(ctx context.Context, id string) (proxmox.Connection, error) {
	return c.kit.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), id)
}

// Guests implements tenant.PVE.
func (c Clusters) Guests(ctx context.Context, connection string) ([]tenant.Guest, error) {
	conn, err := c.load(ctx, connection)
	if err != nil {
		return nil, err
	}
	rows, err := proxmox.Get[[]struct {
		VMID json.Number `json:"vmid"`
		Type string      `json:"type"`
		Node string      `json:"node"`
		Pool string      `json:"pool"`
	}](ctx, c.kit.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		return nil, err
	}
	if rows == nil {
		return nil, errors.New("the cluster returned no guest list")
	}
	guests := make([]tenant.Guest, len(rows))
	for i, r := range rows {
		id, err := strconv.Atoi(r.VMID.String())
		if err != nil {
			return nil, fmt.Errorf("guest with VM id %q", r.VMID)
		}
		guests[i] = tenant.Guest{VMID: id, Type: r.Type, Node: r.Node, Pool: r.Pool}
	}
	return guests, nil
}

// StorageShared implements tenant.PVE.
func (c Clusters) StorageShared(ctx context.Context, connection, storage string) (bool, string, error) {
	conn, err := c.load(ctx, connection)
	if err != nil {
		return false, "", err
	}
	s, err := proxmox.Get[*struct {
		Shared any    `json:"shared"`
		Type   string `json:"type"`
	}](ctx, c.kit.Proxmox, conn, "/storage/"+proxmox.Escape(storage))
	if err != nil {
		return false, "", err
	}
	if s == nil {
		return false, "", errors.New("the cluster returned no storage")
	}
	// As JavaScript decides it: "0" as text counts as shared.
	shared := s.Shared != nil && s.Shared != false && s.Shared != 0.0 && s.Shared != ""
	return shared, s.Type, nil
}

type networks struct{ kit *Kit }

func (n networks) NodeNetworks(ctx context.Context, connection, node string) ([]nodessh.Interface, error) {
	conn, err := Clusters(n).load(ctx, connection)
	if err != nil {
		return nil, err
	}
	return proxmox.Get[[]nodessh.Interface](ctx, n.kit.Proxmox, conn, "/nodes/"+proxmox.Escape(node)+"/network")
}

// recordRefusedCommand logs an SSH command the catalog refused.
func (k *Kit) recordRefusedCommand(ctx context.Context, r nodessh.RefusedCommand) error {
	var op any // null when the command named none
	if r.Op != "" {
		op = string(r.Op)
	}
	_, err := k.Audit.Record(ctx, audit.Entry{Action: "ssh_command_refused", Category: "security", ResourceType: "connection", ResourceID: r.Connection,
		Details: map[string]any{"operation": op, "reason": string(r.Reason), "host": r.Host, "length": r.Length}, Status: audit.Failure, Error: r.Reason.String()})
	return err
}

// hideHosts removes the names of nodes a tenant may not know from an error.
func (k *Kit) hideHosts(ctx context.Context, tenant, text string) string {
	names, err := k.Loader.HiddenHosts(ctx, tenant)
	if err != nil {
		k.Log.Error("cannot hide host names", "error", err)
		return "Server error"
	}
	return proxmox.HideHosts(text, names)
}

type tokenTenants struct{ kit *Kit }

func (t tokenTenants) Connections(ctx context.Context, id string) (map[string]bool, error) {
	set, err := t.kit.Tenants.ConnectionIDs(ctx, id)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, c := range set.Sorted() {
		out[c] = true
	}
	return out, nil
}

func (t tokenTenants) InVDC(ctx context.Context, id string) (bool, error) {
	infra, err := t.kit.Tenants.Infra(ctx, id, "")
	return infra.Kind == tenant.IaaS, err
}

func (t tokenTenants) CheckGuests(ctx context.Context, g apitoken.Guests) error {
	err := t.kit.Tenants.CheckGuests(ctx, t.kit.Clusters(), g.Tenant, tenant.GuestCheck{
		Connection: g.Connection, Type: g.Type, Node: g.Node, AnyType: g.Type == "", AnyNode: g.Node == "", VMIDs: g.VMIDs, AllowMoved: g.MayMove,
	})
	var refused *tenant.Refusal
	if errors.As(err, &refused) {
		if cause := refused.Unwrap(); cause != nil {
			t.kit.Log.Error("cannot check the guests of a token", "error", cause)
		}
		return &apitoken.Refusal{Status: refused.Status, Message: refused.Message}
	}
	return err
}

type tokenJournal struct{ kit *Kit }

func (j tokenJournal) Record(ctx context.Context, tx pgx.Tx, e apitoken.Event) error {
	entry := audit.Entry{Action: e.Action, Category: "api_tokens", ResourceType: e.ResourceType, ResourceID: e.ResourceID,
		ResourceName: e.ResourceName, Details: e.Details, Tenant: e.Tenant, TokenID: e.TokenID}
	if e.Failed {
		entry.Status = audit.Failure
	}
	var err error
	if tx != nil {
		_, err = j.kit.Audit.RecordTx(ctx, tx, entry)
	} else {
		_, err = j.kit.Audit.Record(ctx, entry)
	}
	return err
}
