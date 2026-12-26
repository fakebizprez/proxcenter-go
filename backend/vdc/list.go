package vdc

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Details is a vDC with everything that belongs to it. The fields Go has no
// use for stay as the database wrote them.
type Details struct {
	ID              string          `json:"id"`
	TenantID        string          `json:"tenantId"`
	TenantName      string          `json:"tenantName"`
	Connection      string          `json:"connectionId"`
	Name            string          `json:"name"`
	Slug            string          `json:"slug"`
	Description     *string         `json:"description"`
	Pool            string          `json:"pvePoolName"`
	Zone            *string         `json:"sdnZoneName"`
	EVPNZone        *string         `json:"evpnZoneId"`
	PrimaryStorage  *string         `json:"primaryStorage"`
	ComputePolicy   computePolicy   `json:"computePolicy"`
	BlankVMs        bool            `json:"allowBlankVms"`
	Transport       Transport       `json:"transport"`
	EdgeModel       string          `json:"edgeModel"`
	Enabled         bool            `json:"enabled"`
	CreatedBy       *string         `json:"createdBy"`
	CreatedAt       web.Time        `json:"createdAt"`
	UpdatedAt       web.Time        `json:"updatedAt"`
	Nodes           []string        `json:"nodes"`
	Storages        []string        `json:"storages"`
	Quota           json.RawMessage `json:"quota"`
	Usage           json.RawMessage `json:"usage"`
	SharedBridges   json.RawMessage `json:"sharedBridges"`
	VNets           json.RawMessage `json:"vnets"`
	VLANPools       json.RawMessage `json:"vlanPools"`
	StoragePolicies json.RawMessage `json:"storagePolicies"`
	PBSBindings     json.RawMessage `json:"pbsBindings"`
	ISOLibraries    json.RawMessage `json:"isoLibraries"`
	CatalogGrants   json.RawMessage `json:"catalogGrants"`
	Offers          []string        `json:"offers,omitempty"` // see offers.go

	counted *time.Time // when the usage was read
}

// computePolicy says which processor models a tenant may pick.
type computePolicy struct {
	Mode     string   `json:"cpuModelMode"`
	Allowed  []string `json:"cpuAllowedModels"`
	Default  *string  `json:"cpuDefaultModel"`
	Advanced bool     `json:"cpuAdvancedSettings"`
}

var cpuModel = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)

// clean drops what Node would not write, such as from a row edited by hand.
func (p computePolicy) clean() computePolicy {
	if p.Mode != "custom" && p.Mode != "selected" {
		p.Mode = "unrestricted"
	}
	allowed := []string{}
	if p.Mode == "selected" {
		for _, m := range p.Allowed {
			if m = strings.TrimSpace(m); cpuModel.MatchString(m) && !slices.Contains(allowed, m) {
				allowed = append(allowed, m)
			}
		}
	}
	p.Allowed = allowed
	if p.Default != nil {
		if m := strings.TrimSpace(*p.Default); cpuModel.MatchString(m) {
			p.Default = &m
		} else {
			p.Default = nil
		}
	}
	return p
}

// isoTime writes a time as JavaScript does.
func isoTime(column string) string {
	return `to_char(` + column + `, 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`
}

// theVNet is a network of vdc_vnets n with its subnet s.
var theVNet = `json_build_object('id', n.id, 'vdcId', n.vdc_id, 'pveName', n.pve_name, 'displayName', coalesce(n.display_name, n.pve_name), 'description', n.description,
	'tag', n.vxlan_tag, 'type', n.type, 'bridge', n.bridge, 'zoneName', n.zone_name, 'firewall', n.firewall IS NOT FALSE,
	'subnet', CASE WHEN s.id IS NOT NULL THEN json_build_object('id', s.id, 'vnetId', n.id, 'cidr', s.cidr, 'gateway', s.gateway,
		'dnsServers', to_json(array_remove(regexp_split_to_array(btrim(coalesce(s.dns_servers, ''), E' ,\t\r\n'), '\s*,\s*'), '')), 'ipamEnabled', s.ipam_enabled IS NOT FALSE, 'createdAt', ` + isoTime("s.created_at") + `) END,
	'createdBy', n.created_by, 'createdAt', ` + isoTime("n.created_at") + `)`

var detailsSQL = `SELECT v.id, v.tenant_id, t.name, v.connection_id, v.name, v.slug, v.description, v.pve_pool_name, v.sdn_zone_name, v.evpn_zone_id, v.primary_storage,
	v.cpu_model_mode, v.cpu_allowed_models, v.cpu_default_model, v.cpu_advanced_settings, v.allow_blank_vms, ` + TransportColumns + `, v.edge_model, v.enabled IS NOT FALSE,
	v.created_by, v.created_at, v.updated_at,
	ARRAY(SELECT node_name FROM vdc_nodes WHERE vdc_id = v.id), ARRAY(SELECT storage_id FROM vdc_storages WHERE vdc_id = v.id),
	(SELECT json_build_object('maxVcpus', max_vcpus, 'maxRamMb', max_ram_mb, 'maxStorageMb', max_storage_mb, 'maxVms', max_vms, 'maxSnapshots', max_snapshots, 'maxBackups', max_backups, 'maxVnets', max_vnets) FROM vdc_quotas WHERE vdc_id = v.id),
	(SELECT json_build_object('usedVcpus', used_vcpus, 'usedRamMb', used_ram_mb, 'usedStorageMb', used_storage_mb, 'usedVms', used_vms, 'usedSnapshots', used_snapshots, 'usedBackups', used_backups,
		'usedStorageByStorage', used_storage_by_storage, 'lastSyncedAt', ` + isoTime("last_synced_at") + `) FROM vdc_usage_cache WHERE vdc_id = v.id),
	coalesce((SELECT json_agg(json_build_object('id', id, 'vdcId', vdc_id, 'bridge', bridge, 'label', label, 'createdAt', ` + isoTime("created_at") + `) ORDER BY bridge) FROM vdc_shared_bridges WHERE vdc_id = v.id), '[]'),
	coalesce((SELECT json_agg(` + theVNet + ` ORDER BY n.pve_name) FROM vdc_vnets n LEFT JOIN vdc_subnets s ON s.vnet_id = n.id WHERE n.vdc_id = v.id), '[]'),
	coalesce((SELECT json_agg(json_build_object('id', id, 'vdcId', vdc_id, 'bridge', bridge, 'rangeStart', range_start, 'rangeEnd', range_end, 'createdAt', ` + isoTime("created_at") + `) ORDER BY bridge, range_start) FROM vdc_vlan_pools WHERE vdc_id = v.id), '[]'),
	coalesce((SELECT json_agg(json_build_object('policyId', p.id, 'name', p.name, 'storageId', p.storage_id, 'iopsRd', p.iops_rd, 'iopsWr', p.iops_wr, 'mbpsRd', p.mbps_rd, 'mbpsWr', p.mbps_wr, 'quotaMb', vp.quota_mb) ORDER BY vp.created_at)
		FROM vdc_storage_policies vp JOIN storage_policies p ON p.id = vp.policy_id WHERE vp.vdc_id = v.id), '[]'),
	coalesce((SELECT json_agg(json_build_object('id', b.id, 'vdcId', b.vdc_id, 'pbsConnectionId', b.pbs_connection_id, 'pbsConnectionName', coalesce(c.name, b.pbs_connection_id), 'datastore', b.datastore, 'namespace', b.namespace,
			'mode', b.mode, 'createdAt', ` + isoTime("b.created_at") + `, 'pveStorages', coalesce((SELECT json_agg(json_build_object('id', id, 'pveConnectionId', pve_connection_id, 'pveStorageName', pve_storage_name, 'managed', managed))
				FROM vdc_pbs_pve_storages WHERE vdc_pbs_namespace_id = b.id), '[]')) ORDER BY coalesce(c.name, b.pbs_connection_id) COLLATE "und-x-icu", b.datastore COLLATE "und-x-icu", b.namespace COLLATE "und-x-icu")
		FROM vdc_pbs_namespaces b LEFT JOIN "Connection" c ON c.id = b.pbs_connection_id WHERE b.vdc_id = v.id), '[]'),
	coalesce((SELECT json_agg(json_build_object('storageId', storage_id, 'allowUploads', allow_uploads) ORDER BY storage_id) FROM vdc_iso_libraries WHERE vdc_id = v.id), '[]'),
	(SELECT json_build_object('imageIds', coalesce(json_agg(image_id) FILTER (WHERE image_id IS NOT NULL), '[]'), 'blueprintIds', coalesce(json_agg(blueprint_id) FILTER (WHERE blueprint_id IS NOT NULL), '[]')) FROM catalog_grants WHERE vdc_id = v.id),
	` + offersSQL() + `, (SELECT last_synced_at FROM vdc_usage_cache WHERE vdc_id = v.id)
	FROM vdcs v JOIN tenants t ON t.id = v.tenant_id `

// List returns vDCs by name, where the condition is about vdcs v.
func List(ctx context.Context, db authz.Querier, where string, args ...any) ([]Details, error) {
	rows, err := db.Query(ctx, detailsSQL+`WHERE `+where+` ORDER BY v.name`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Details, error) {
		var (
			d Details
			t Transport
		)
		p := &d.ComputePolicy
		err := row.Scan(append(append([]any{&d.ID, &d.TenantID, &d.TenantName, &d.Connection, &d.Name, &d.Slug, &d.Description, &d.Pool, &d.Zone, &d.EVPNZone, &d.PrimaryStorage,
			&p.Mode, &p.Allowed, &p.Default, &p.Advanced, &d.BlankVMs}, t.Fields()...), &d.EdgeModel, &d.Enabled, &d.CreatedBy, &d.CreatedAt, &d.UpdatedAt, &d.Nodes, &d.Storages,
			&d.Quota, &d.Usage, &d.SharedBridges, &d.VNets, &d.VLANPools, &d.StoragePolicies, &d.PBSBindings, &d.ISOLibraries, &d.CatalogGrants, &d.Offers, &d.counted)...)
		if err != nil {
			return d, err
		}
		d.ComputePolicy, d.Transport = p.clean(), t.Clean()
		if first := d.PrimaryStorage; first != nil && *first != "" {
			d.Storages = append([]string{*first}, slices.DeleteFunc(d.Storages, func(s string) bool { return s == *first })...)
		}
		return d, nil
	})
}

// fresh is how old the usage figures of a vDC may be in the list. The dialog
// that makes a VM compares them with the quota.
const fresh = 15 * time.Second

// lister makes the list of vDCs. It knows which clusters did not answer lately,
// so that not every request waits for them again.
type lister struct {
	missed sync.Map // when a vDC could not be counted, by its id
	counts sync.Map // a turn for whoever counts a vDC, by its id
}

// count counts what a vDC uses. Of several requests at once one does, and the others wait
// for its figures.
func (l *lister) count(c *api.Call, v Details) error {
	turn, _ := l.counts.LoadOrStore(v.ID, make(chan struct{}, 1))
	select {
	case turn.(chan struct{}) <- struct{}{}:
		defer func() { <-turn.(chan struct{}) }()
	case <-c.Context().Done():
		return c.Context().Err()
	}
	now, err := List(c.Context(), c.DB, `v.id = $1`, v.ID)
	if err != nil || len(now) == 0 || !l.due(now[0]) {
		return err
	}
	if err := refreshUsage(c.Context(), c.Kit, now[0]); err != nil {
		if c.Context().Err() == nil { // nobody gave up waiting
			l.missed.Store(v.ID, time.Now())
		}
		return err
	}
	l.missed.Delete(v.ID)
	return nil
}

func (l *lister) due(v Details) bool {
	if v.counted != nil && time.Since(*v.counted) <= fresh {
		return false
	}
	missed, ok := l.missed.Load(v.ID)
	return !ok || time.Since(missed.(time.Time)) > fresh
}

// list answers with the vDCs of the caller's tenant, or with the one a provider
// administrator names in targetVdcId. While a cluster is away, the figures of
// before stay, with their time. With usage=stored nothing is counted, for a page that does
// not show them.
func (l *lister) list(c *api.Call) error {
	if _, err := c.Scope("vm.view"); err != nil {
		return err
	}
	read, err := reader(c)
	if err != nil {
		return err
	}
	found, err := read()
	if err != nil {
		return err
	}
	var work sync.WaitGroup
	refreshed := false
	stored := c.R.URL.Query().Get("usage") == "stored"
	for _, v := range found {
		if stored || !l.due(v) {
			continue
		}
		refreshed = true
		work.Go(func() {
			if err := l.count(c, v); err != nil {
				c.Log.Warn("cannot count what a vDC uses", "vdc", v.ID, "error", err)
			}
		})
	}
	if work.Wait(); refreshed {
		if found, err = read(); err != nil {
			return err
		}
	}
	return c.JSON(http.StatusOK, data{found})
}

func reader(c *api.Call) (func() ([]Details, error), error) {
	if id := c.R.URL.Query().Get("targetVdcId"); id != "" {
		if err := CheckTarget(c, id); err != nil {
			return nil, err
		}
		return func() ([]Details, error) { return List(c.Context(), c.DB, `v.id = $1`, id) }, nil
	}
	if err := c.Tenants.CheckTenant(c.Context(), c.TenantCaller()); err != nil {
		return nil, err
	}
	shows := func(Details) bool { return true }
	if c.Caller.Kind == principal.Session {
		g, err := c.Grants()
		if err != nil {
			return nil, err
		}
		scopes := g.ScopesFor("vm.view")
		shows = func(d Details) bool { return tenant.ShowsVDC(scopes, d.Connection, d.Pool, d.Nodes) }
	}
	return func() ([]Details, error) {
		all, err := List(c.Context(), c.DB, `v.tenant_id = $1`, c.Caller.Tenant)
		if err != nil {
			return nil, err
		}
		all = slices.DeleteFunc(all, func(d Details) bool { return !shows(d) })
		return apitoken.Filter(c.Context(), c.Tokens, c.Caller, all, func(d Details) []string { return []string{d.Connection} })
	}, nil
}

// CheckTarget lets a provider administrator look at the vDC of a tenant as that
// tenant does, to deploy into it.
func CheckTarget(c *api.Call, id string) error {
	if c.Caller.Kind != principal.Session || c.Caller.Tenant != authz.DefaultTenant {
		return api.Refuse(http.StatusForbidden, "Only a provider administrator can target a tenant vDC.")
	}
	if err := c.CanGlobally("admin.settings"); err != nil {
		return err
	}
	var usable bool
	err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT FROM vdcs v JOIN tenants t ON t.id = v.tenant_id WHERE v.id = $1 AND v.enabled AND t.enabled AND t.id <> $2)`,
		id, authz.DefaultTenant).Scan(&usable)
	if err != nil {
		return err
	}
	if !usable {
		return api.Refuse(http.StatusNotFound, "This vDC does not exist or is disabled.")
	}
	return nil
}

// ComputePolicy says which processor models a tenant may pick.
type ComputePolicy = computePolicy

// CPUModel matches the name of a processor model.
var CPUModel = cpuModel
