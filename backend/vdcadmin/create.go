package vdcadmin

import (
	"context"
	"crypto/sha1" //nolint:gosec // names a zone, guards nothing
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
)

// provider loads a cluster for the server itself, after the caller was found to
// be an administrator of the provider.
var provider = proxmox.System(authz.DefaultTenant)

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

var (
	slugForm = regexp.MustCompile(`^[a-z0-9-]+$`)
	zoneForm = regexp.MustCompile(`^[a-z][a-z0-9]{0,7}$`)
	notPlain = regexp.MustCompile(`[^a-z0-9]`)
)

// plan is a vDC that is about to be made.
type plan struct {
	wishes
	id, tenant, tenantSlug, connection, name, slug string
	description, createdBy                         *string
	nodes                                          []string
	storage, edge                                  string
	compute                                        vdc.ComputePolicy
	blank                                          bool
	transport                                      vdc.Transport
	evpn                                           *string
	ownZone                                        bool
	zone                                           string // "" when it lives in the EVPN zone alone
}

func (p plan) pool() string { return "vdc-" + p.tenantSlug + "-" + p.slug }

func create(c *api.Call) error {
	in, err := body(c)
	if err != nil {
		return err
	}
	p, err := readPlan(c, in)
	if err != nil {
		return err
	}
	if len(p.bridges) > 0 {
		if err := c.CanGlobally("admin.settings"); err != nil {
			return err
		}
	}
	var (
		ctx  = context.WithoutCancel(c.Context())
		pve  vdcnet.Cluster
		made vdc.Details
	)
	if err := vdcnet.Alone(ctx, c.Kit, func() (err error) {
		if err := p.check(ctx, c.Kit); err != nil {
			return err
		}
		if pve, err = vdcnet.Open(ctx, c.Kit, p.connection); err != nil {
			return failed(http.StatusInternalServerError, "", err)
		}
		if p.zone != "" {
			if err := pve.Clear(); err != nil {
				return failed(http.StatusInternalServerError, "", err)
			}
		}
		return p.make(ctx, c, pve, map[string]any{"tenantId": p.tenant, "connectionId": p.connection, "slug": p.slug, "nodes": p.nodes, "primaryStorage": in["primaryStorage"]})
	}); err != nil {
		return err
	}
	held := false
	if p.zone != "" {
		if err := pve.Apply(); err != nil {
			held = vdcnet.Paused(err)
			c.Log.Warn("cannot apply the zone of a new vDC", "vdc", p.id, "error", err)
		}
	}
	found, err := vdc.List(ctx, c.DB, `v.id = $1`, p.id)
	if err == nil && len(found) == 0 {
		err = errNoVDC
	}
	if err != nil {
		return err
	}
	made = found[0]
	return c.JSON(http.StatusCreated, done{made, held})
}

func readPlan(c *api.Call, in loose.Object) (p plan, err error) {
	for _, key := range []string{"tenantId", "connectionId", "name", "slug"} {
		if !loose.Truthy(in[key]) {
			return p, bad("tenantId, connectionId, name, and slug are required")
		}
	}
	p = plan{id: ids.UUID(), tenant: in.String("tenantId"), connection: in.String("connectionId"), name: in.String("name"), slug: in.String("slug"),
		edge: "tenant", blank: in["allowBlankVms"] == true, ownZone: in["ownVxlanZone"] != false}
	if p.tenant == "" || p.connection == "" || p.name == "" {
		return p, wrong("tenantId, connectionId and name must be texts")
	}
	if !slugForm.MatchString(p.slug) {
		return p, bad("slug must contain only lowercase letters, numbers, and hyphens")
	}
	if p.nodes, _, err = readNodes(in); err != nil {
		return p, err
	}
	if len(p.nodes) == 0 {
		if p.nodes = clusterNodes(c, p.connection); len(p.nodes) == 0 {
			return p, api.Refuse(http.StatusBadGateway, "The cluster nodes could not be read. Retry, or send nodes explicitly.")
		}
	}
	if p.storage = strings.TrimSpace(in.String("primaryStorage")); p.storage == "" {
		return p, bad("primaryStorage is required (a single shared storage advertising content=images)")
	}
	var ok bool
	if p.description, ok = in.Text("description"); !ok {
		return p, wrong("description must be a text")
	}
	if c.Caller.Kind == principal.Session {
		p.createdBy = &c.Caller.UserID
	}
	if p.wishes, err = readWishes(in); err != nil {
		return p, err
	}
	transport, _ := in["transport"].(map[string]any)
	if p.transport, err = readTransport(transport, vdc.Transport{Mode: "cluster", Sharing: "shared", Peers: []string{}, NodeAddresses: map[string]string{}}); err != nil {
		return p, err
	}
	edge, err := readEdge(in["edgeModel"])
	if err != nil {
		return p, err
	}
	if edge != nil {
		p.edge = *edge
	}
	p.compute = readPolicy(in["computePolicy"], vdc.ComputePolicy{Mode: "unrestricted", Allowed: []string{}, Advanced: true})
	if id := in.String("evpnZoneId"); id != "" {
		p.evpn = &id
	}
	if loose.Truthy(in["sdnZoneName"]) {
		p.zone = strings.ToLower(strings.TrimSpace(loose.Text(in["sdnZoneName"])))
	}
	return p, nil
}

// readNodes returns the names of nodes in a request, and whether it has any
// list of them.
func readNodes(in loose.Object) (names []string, sent bool, err error) {
	all, sent, err := listOf(in, "nodes")
	names = []string{}
	for _, v := range all {
		name, ok := v.(string)
		if !ok || !nodeName.MatchString(name) {
			return nil, sent, wrong("nodes must be a list of node names")
		}
		names = append(names, name)
	}
	return names, sent, err
}

func clusterNodes(c *api.Call, connection string) (names []string) {
	conn, err := c.PVE(connection)
	if err != nil {
		return nil
	}
	found, err := proxmox.Get[[]struct{ Node any }](c.Context(), c.Proxmox, conn, "/nodes")
	if err != nil {
		c.Log.Warn("cannot list the nodes of a cluster", "connection", connection, "error", err)
	}
	for _, n := range found {
		if name, _ := n.Node.(string); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// check decides whether the vDC may be made, and names its zone.
func (p *plan) check(ctx context.Context, k *api.Kit) error {
	if p.tenant == authz.DefaultTenant {
		return bad("vDCs cannot be created on the provider tenant (default)")
	}
	var (
		there          *string
		taken, inPool  bool
		describeTenant = k.DB.QueryRow(ctx, `SELECT slug, (SELECT name FROM vdcs WHERE tenant_id = t.id AND connection_id = $2), EXISTS (SELECT FROM vdcs WHERE tenant_id = t.id AND slug = $3),
			EXISTS (SELECT FROM provider_connections WHERE connection_id = $2) FROM tenants t WHERE id = $1`, p.tenant, p.connection, p.slug)
	)
	err := describeTenant.Scan(&p.tenantSlug, &there, &taken, &inPool)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return bad("Tenant not found: %s", p.tenant)
	case err != nil:
		return err
	case there != nil:
		return conflict(`Tenant already has a vDC on this cluster ("%s"). One vDC per tenant per cluster.`, *there)
	case taken:
		return conflict(`A vDC with slug "%s" already exists for this tenant (two clusters with the same display name? rename one connection)`, p.slug)
	case !inPool:
		return bad("Connection %s is not in the provider pool — vDCs can only be created on provider-pool connections", p.connection)
	}
	// "a-b" with "c" and "a" with "b-c" give the same name.
	var owner string
	err = k.DB.QueryRow(ctx, `SELECT name FROM vdcs WHERE connection_id = $1 AND pve_pool_name = $2`, p.connection, p.pool()).Scan(&owner)
	if err == nil {
		return conflict(`The pool "%s" belongs to vDC "%s" already. Choose another slug.`, p.pool(), owner)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err := p.wishes.check(ctx, k, p.connection, ""); err != nil {
		return failed(http.StatusInternalServerError, "", err)
	}
	if err := checkTransport(ctx, k, p.connection, "", p.transport); err != nil {
		return err
	}
	if p.evpn != nil {
		if err := checkZone(ctx, k, *p.evpn, p.connection); err != nil {
			return err
		}
	}
	if !p.ownZone {
		if p.zone = ""; p.evpn == nil {
			return bad("EVPN zone: a vDC without its own VXLAN zone must be attached to an EVPN zone.")
		}
		return nil
	}
	used := func(name string) (used bool, err error) {
		err = k.DB.QueryRow(ctx, `SELECT EXISTS (SELECT FROM vdcs WHERE connection_id = $1 AND sdn_zone_name = $2) OR EXISTS (SELECT FROM sdn_vlan_zones WHERE connection_id = $1 AND zone_name = $2)
			OR EXISTS (SELECT FROM sdn_evpn_zones WHERE zone_name = $2)`, p.connection, name).Scan(&used)
		return used, err
	}
	if p.zone != "" {
		if !zoneForm.MatchString(p.zone) {
			return wrong("SDN zone ID must be 1-8 lowercase alphanumeric characters, starting with a letter.")
		}
		if is, err := used(p.zone); err != nil || is {
			return errors.Join(err, wrong(`SDN zone ID "`+p.zone+`" is already in use on this connection.`))
		}
		return nil
	}
	for _, p.zone = range zoneNames(p.id, p.slug) {
		if is, err := used(p.zone); err != nil || !is {
			return err
		}
	}
	return wrong("Cannot generate unique SDN zone name for vDC " + p.id + " (slug=" + p.slug + ")")
}

// zoneNames are the names a zone may get: made from the slug, or from less of it
// and the id. Proxmox allows eight characters.
func zoneNames(id, slug string) []string {
	plain, sum := notPlain.ReplaceAllString(slug, ""), sha1.Sum([]byte(id)) //nolint:gosec
	cut := func(n int) string { return plain[:min(n, len(plain))] }
	return []string{"z" + cut(7), "z" + cut(5) + hex.EncodeToString(sum[:1])}
}

// make makes the pool, the zone and the rows, and takes back what it made when
// a step fails. A pool or a zone that was there already stays.
func (p plan) make(ctx context.Context, c *api.Call, pve vdcnet.Cluster, details map[string]any) error {
	var want vdcnet.Zone
	pool := p.pool()
	_, err := c.Proxmox.PVE(ctx, pve.Conn, proxmox.Request{Method: http.MethodPost, Path: "/pools", Body: proxmox.Form{{"poolid", pool}, {"comment", "ProxCenter vDC: " + p.name}}})
	madePool := err == nil
	if err != nil && !strings.Contains(err.Error(), "already exists") {
		return failed(http.StatusInternalServerError, `Failed to create PVE pool "`+pool+`": `, err)
	}
	dropPool := func() {
		if !madePool {
			return
		}
		if err := deletePool(ctx, c.Kit, pve.Conn, pool); err != nil {
			c.Log.Error("a pool stays in Proxmox that belongs to no vDC", "pool", pool, "error", err)
		}
	}
	madeZone := false
	if p.zone != "" {
		if want, err = pve.Wanted(p.transport); err == nil {
			madeZone, err = pve.CreateZone(p.zone, want)
		}
		if err != nil {
			if proxmox.MaybeDone(err) {
				c.Log.Error("nobody knows whether Proxmox made the zone of a vDC that failed", "zone", p.zone)
			}
			dropPool()
			return failed(http.StatusInternalServerError, "Failed to create SDN zone: ", err)
		}
	}

	err = tx(ctx, c.Kit, func(tx pgx.Tx) error { return p.write(ctx, c, tx, details) })
	if err == nil {
		return nil
	}
	// The database may have kept the rows although its answer got lost.
	var kept bool
	if lookup := c.DB.QueryRow(ctx, `SELECT EXISTS (SELECT FROM vdcs WHERE id = $1)`, p.id).Scan(&kept); lookup != nil {
		c.Log.Error("nobody knows whether a new vDC was written down, so its pool and zone stay", "vdc", p.id, "pool", pool, "zone", p.zone, "error", lookup)
		return err
	}
	if kept {
		return nil
	}
	if madeZone {
		if err := pve.DeleteZone(p.zone); err != nil {
			c.Log.Error("a zone stays in Proxmox that belongs to no vDC", "zone", p.zone, "error", err)
		}
	}
	dropPool()
	if duplicate(err) {
		return errTaken
	}
	return err
}

var errTaken = conflict("A vDC already exists for this tenant on this cluster (or its slug is already taken).")

func (p plan) write(ctx context.Context, c *api.Call, tx pgx.Tx, details map[string]any) error {
	var zone *string
	if p.zone != "" {
		zone = &p.zone
	}
	at, t := now(), p.transport
	if _, err := tx.Exec(ctx, `INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, description, pve_pool_name, sdn_zone_name, evpn_zone_id, primary_storage, cpu_model_mode, cpu_allowed_models, cpu_default_model, cpu_advanced_settings, allow_blank_vms,
			vxlan_transport_mode, transport_sharing, vni_range_start, vni_range_end, vxlan_peers, vxlan_mtu, transport_vlan_id, transport_device, transport_cidr, transport_node_addresses, edge_model, enabled, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, true, $27, $28, $28)`,
		p.id, p.tenant, p.connection, p.name, p.slug, p.description, p.pool(), zone, p.evpn, p.storage, p.compute.Mode, p.compute.Allowed, p.compute.Default, p.compute.Advanced, p.blank,
		t.Mode, t.Sharing, t.VNIStart, t.VNIEnd, t.Peers, t.MTU, t.VLAN, t.Device, t.CIDR, t.NodeAddresses, p.edge, p.createdBy, at); err != nil {
		return err
	}
	if err := writeNodes(ctx, tx, p.id, p.nodes); err != nil {
		return err
	}
	if err := p.replace(ctx, tx, p.id, p.createdBy); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO vdc_usage_cache (id, vdc_id, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_snapshots, used_backups) VALUES ($1, $2, 0, 0, 0, 0, 0, 0)`, ids.UUID(), p.id); err != nil {
		return err
	}
	_, err := c.Audit.RecordTx(ctx, tx, record("create", p.id, p.name, details))
	return err
}

// record is the audit row of a change that was made.
func record(action, id, name string, details map[string]any) audit.Entry {
	return audit.Entry{Action: action, Category: "settings", ResourceType: "vdc", ResourceID: id, ResourceName: name, Details: details}
}

func writeNodes(ctx context.Context, tx pgx.Tx, id string, names []string) error {
	b := &pgx.Batch{}
	for _, name := range names {
		b.Queue(`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ($1, $2, $3)`, ids.UUID(), id, name)
	}
	return tx.SendBatch(ctx, b).Close()
}
