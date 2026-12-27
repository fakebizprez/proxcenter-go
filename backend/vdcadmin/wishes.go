package vdcadmin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
)

type (
	bridge struct {
		Name  string  `json:"bridge"`
		Label *string `json:"label"`
	}
	vlans struct {
		bridge      string
		first, last int
	}
	assignment struct {
		policy string
		quota  *int
	}
	library struct {
		storage string
		uploads bool
	}
)

// wishes are the parts of a vDC that both a new one and a change can have. Nil
// means that a part was not sent.
type wishes struct {
	bridges   []bridge
	vlans     []vlans
	policies  []assignment
	libraries []library
	quota     *[7]*int
	images    []string
	blueprint []string
	granted   bool // some catalog grants were sent
}

// listOf returns a list from a request. Null and what is not there count as not
// sent.
func listOf(in loose.Object, key string) ([]any, bool, error) {
	v := in[key]
	if !loose.Truthy(v) {
		return nil, false, nil
	}
	all, ok := v.([]any)
	if !ok {
		return nil, false, wrong(key + " must be a list")
	}
	return all, true, nil
}

// raw writes a value as JavaScript puts it into a text.
func raw(o loose.Object, key string) string {
	v, sent := o[key]
	switch v := v.(type) {
	case nil:
		if sent {
			return "null"
		}
		return "undefined"
	case string, float64, bool:
		return loose.Text(v)
	default:
		text, _ := json.Marshal(v)
		return string(text)
	}
}

func readWishes(in loose.Object) (w wishes, err error) {
	if w.bridges, err = readBridges(in); err != nil {
		return w, err
	}
	if w.vlans, err = readVLANs(in); err != nil {
		return w, err
	}
	policies, sent, err := listOf(in, "storagePolicies")
	if err != nil {
		return w, err
	}
	if sent {
		w.policies = []assignment{}
	}
	for _, v := range policies {
		o, _ := v.(map[string]any)
		id, ok := o["policyId"].(string)
		if !ok {
			return w, wrong("Each storage policy needs a policyId")
		}
		a := assignment{policy: id}
		n, whole := loose.Integer(o["quotaMb"])
		if _, sent := o["quotaMb"]; !sent || o["quotaMb"] != nil && (!whole || n <= 0) {
			a.quota = new(int) // refused once the policy is known
		} else if whole {
			a.quota = &n
		}
		w.policies = append(w.policies, a)
	}
	if all, isList := in["isoLibraries"].([]any); isList {
		if w.libraries, err = readLibraries(all); err != nil {
			return w, err
		}
	}
	if loose.Truthy(in["quota"]) {
		o, _ := in["quota"].(map[string]any)
		w.quota = &[7]*int{}
		for i, key := range []string{"maxVcpus", "maxRamMb", "maxStorageMb", "maxVms", "maxSnapshots", "maxBackups", "maxVnets"} {
			if o[key] == nil {
				continue
			}
			n, ok := loose.Integer(o[key])
			if !ok {
				return w, wrong("The quota " + key + " must be a whole number or null")
			}
			w.quota[i] = &n
		}
	}
	if grants, ok := in["catalogGrants"].(map[string]any); ok {
		w.granted = true
		w.images, w.blueprint = idList(grants["imageIds"]), idList(grants["blueprintIds"])
	}
	return w, nil
}

func readBridges(in loose.Object) ([]bridge, error) {
	all, sent, err := listOf(in, "sharedBridges")
	if err != nil || !sent {
		return nil, err
	}
	out := []bridge{}
	for _, v := range all {
		o, _ := v.(map[string]any)
		name, ok := o["bridge"].(string)
		label, fine := loose.Object(o).Text("label")
		if !ok || !fine {
			return nil, wrong("Each shared bridge needs a name")
		}
		out = append(out, bridge{name, label})
	}
	return out, nil
}

func (p vlans) overlaps(o vlans) bool {
	return p.bridge == o.bridge && p.first <= o.last && o.first <= p.last
}

func readVLANs(in loose.Object) ([]vlans, error) {
	all, sent, err := listOf(in, "vlanPools")
	if err != nil || !sent {
		return nil, err
	}
	const highest = 4094
	out := []vlans{}
	for _, v := range all {
		o, _ := v.(map[string]any)
		name, _ := o["bridge"].(string)
		first, ok1 := loose.Integer(o["rangeStart"])
		last, ok2 := loose.Integer(o["rangeEnd"])
		if name == "" || !ok1 || !ok2 || first < 1 || last > highest || first > last {
			return nil, bad("VLAN pool range %s-%s is invalid (bounds 1-4094, start <= end)", raw(o, "rangeStart"), raw(o, "rangeEnd"))
		}
		out = append(out, vlans{name, first, last})
	}
	for i, a := range out {
		for _, b := range out[i+1:] {
			if a.overlaps(b) {
				return nil, bad(`VLAN pool ranges %d-%d and %d-%d overlap on bridge "%s"`, a.first, a.last, b.first, b.last, a.bridge)
			}
		}
	}
	return out, nil
}

var storageID = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// readLibraries takes names, or objects that also say whether the tenant may
// upload. A storage named twice may get uploads if either says so.
func readLibraries(all []any) ([]library, error) {
	out := []library{}
	for _, v := range all {
		l := library{}
		if o, ok := v.(map[string]any); ok {
			l = library{loose.Text(o["storageId"]), o["allowUploads"] == true}
		} else if text, ok := v.(string); ok {
			l.storage = text
		}
		if l.storage = strings.TrimSpace(l.storage); l.storage == "" {
			continue
		}
		if i := slices.IndexFunc(out, func(o library) bool { return o.storage == l.storage }); i >= 0 {
			out[i].uploads = out[i].uploads || l.uploads
			continue
		}
		out = append(out, l)
	}
	for _, l := range out {
		if !storageID.MatchString(l.storage) {
			return nil, bad(`Invalid ISO library storage id "%s"`, l.storage)
		}
	}
	return out, nil
}

// idList keeps the texts of a list, each once, and returns nil for anything
// else.
func idList(v any) []string {
	all, ok := v.([]any)
	if !ok {
		return nil
	}
	out := []string{}
	for _, v := range all {
		text, _ := v.(string)
		if text = strings.TrimSpace(text); text != "" && !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	return out
}

func readEdge(v any) (*string, error) {
	text, ok := v.(string)
	if !ok {
		return nil, nil
	}
	if text != "tenant" && text != "platform" {
		return nil, wrong("edgeModel must be one of: tenant, platform")
	}
	return &text, nil
}

// readPolicy reads which processors a tenant may pick. What is not sent, or is
// no value, stays as in base.
func readPolicy(v any, base vdc.ComputePolicy) vdc.ComputePolicy {
	in, ok := v.(map[string]any)
	if !ok {
		return base
	}
	if mode, _ := in["cpuModelMode"].(string); slices.Contains([]string{"unrestricted", "custom", "selected"}, mode) {
		base.Mode = mode
	}
	if all, ok := in["cpuAllowedModels"].([]any); ok {
		base.Allowed = []string{}
		for _, v := range all {
			if name := strings.TrimSpace(loose.Text(v)); vdc.CPUModel.MatchString(name) && !slices.Contains(base.Allowed, name) {
				base.Allowed = append(base.Allowed, name)
			}
		}
	}
	if base.Mode != "selected" {
		base.Allowed = []string{}
	}
	if v, sent := in["cpuDefaultModel"]; sent {
		base.Default = nil
		if name, _ := v.(string); vdc.CPUModel.MatchString(strings.TrimSpace(name)) {
			name = strings.TrimSpace(name)
			base.Default = &name
		}
	}
	if advanced, ok := in["cpuAdvancedSettings"].(bool); ok {
		base.Advanced = advanced
	}
	return base
}

// check compares the wishes with the database and the cluster. except is the
// vDC that is changed.
func (w wishes) check(ctx context.Context, k *api.Kit, connection, except string) error {
	if err := w.checkVLANs(ctx, k, connection, except); err != nil {
		return err
	}
	if err := w.checkPublic(ctx, k, connection); err != nil {
		return err
	}
	if err := w.checkPolicies(ctx, k, connection); err != nil {
		return err
	}
	if len(w.libraries) > 0 {
		conn, err := k.Loader.PVE(ctx, provider, connection)
		if err != nil {
			return err
		}
		storages, err := proxmox.Get[[]map[string]any](ctx, k.Proxmox, conn, "/storage")
		if err != nil {
			return err
		}
		for _, l := range w.libraries {
			if !slices.ContainsFunc(storages, func(s map[string]any) bool {
				return loose.Text(s["storage"]) == l.storage && slices.Contains(strings.Split(strings.ReplaceAll(loose.Text(s["content"]), " ", ""), ","), "iso")
			}) {
				return bad(`Storage "%s" does not exist on this cluster or does not hold ISO content`, l.storage)
			}
		}
	}
	for _, g := range []struct {
		wanted      []string
		kind, table string
	}{{w.images, "images", "custom_images"}, {w.blueprint, "blueprints", "blueprints"}} {
		rows, _ := k.DB.Query(ctx, `SELECT id FROM unnest($1::text[]) WITH ORDINALITY w (id, n) WHERE NOT EXISTS (SELECT FROM `+g.table+` t WHERE t.id = w.id AND t.tenant_id = 'default') ORDER BY n`, g.wanted)
		missing, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if len(missing) > 0 {
			return wrong("Only provider " + g.kind + " can be granted to a vDC (unknown or not provider-owned: " + strings.Join(missing, ", ") + ")")
		}
	}
	return nil
}

func (w wishes) checkVLANs(ctx context.Context, k *api.Kit, connection, except string) error {
	type other struct {
		vlans
		owner string
	}
	rows, _ := k.DB.Query(ctx, `SELECT p.bridge, p.range_start, p.range_end, v.name FROM vdc_vlan_pools p JOIN vdcs v ON v.id = p.vdc_id WHERE v.connection_id = $1 AND v.id <> $2 ORDER BY v.created_at, p.range_start`, connection, except)
	others, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (o other, err error) {
		return o, row.Scan(&o.bridge, &o.first, &o.last, &o.owner)
	})
	if err != nil {
		return err
	}
	for _, p := range w.vlans {
		for _, o := range others {
			if p.overlaps(o.vlans) {
				return bad(`VLAN pool %d-%d on bridge "%s" overlaps vDC "%s" (%d-%d)`, p.first, p.last, p.bridge, o.owner, o.first, o.last)
			}
		}
	}
	return nil
}

func (w wishes) checkPolicies(ctx context.Context, k *api.Kit, connection string) error {
	for i, a := range w.policies {
		if slices.ContainsFunc(w.policies[:i], func(b assignment) bool { return a.policy == b.policy }) {
			return bad("Storage policy %s is listed twice", a.policy)
		}
	}
	for _, a := range w.policies {
		var ours bool
		if err := k.DB.QueryRow(ctx, `SELECT EXISTS (SELECT FROM storage_policies WHERE id = $1 AND connection_id = $2)`, a.policy, connection).Scan(&ours); err != nil {
			return err
		}
		if !ours {
			return bad("Storage policy %s does not belong to this connection", a.policy)
		}
		if a.quota != nil && *a.quota <= 0 {
			return bad("Storage policy quota must be a positive integer (MB) or null")
		}
	}
	return nil
}

// checkZone refuses an EVPN zone that does not run on the cluster.
func checkZone(ctx context.Context, k *api.Kit, zone, connection string) error {
	var (
		name    string
		carried bool
	)
	err := k.DB.QueryRow(ctx, `SELECT name, EXISTS (SELECT FROM sdn_evpn_zone_members m WHERE m.zone_id = z.id AND m.connection_id = $2) FROM sdn_evpn_zones z WHERE id = $1`, zone, connection).Scan(&name, &carried)
	if errors.Is(err, pgx.ErrNoRows) {
		return api.Refuse(http.StatusNotFound, "EVPN zone: not found.")
	}
	if err == nil && !carried {
		return bad(`EVPN zone: "%s" is not carried by the cluster of this vDC. Add the cluster to the zone first.`, name)
	}
	return err
}

// replace writes the wishes that were sent over what a vDC has. by is who gives
// the catalog grants.
func (w wishes) replace(ctx context.Context, tx pgx.Tx, id string, by *string) error {
	b := &pgx.Batch{}
	clear := func(table string, sent bool) {
		if sent {
			b.Queue(`DELETE FROM `+table+` WHERE vdc_id = $1`, id)
		}
	}
	at := now()
	clear("vdc_shared_bridges", w.bridges != nil)
	for _, s := range w.bridges {
		b.Queue(`INSERT INTO vdc_shared_bridges (id, vdc_id, bridge, label, created_at) VALUES ($1, $2, $3, $4, $5)`, ids.UUID(), id, s.Name, s.Label, at)
	}
	clear("vdc_vlan_pools", w.vlans != nil)
	for _, p := range w.vlans {
		b.Queue(`INSERT INTO vdc_vlan_pools (id, vdc_id, bridge, range_start, range_end, created_at) VALUES ($1, $2, $3, $4, $5, $6)`, ids.UUID(), id, p.bridge, p.first, p.last, at)
	}
	clear("vdc_iso_libraries", w.libraries != nil)
	for _, l := range w.libraries {
		b.Queue(`INSERT INTO vdc_iso_libraries (id, vdc_id, storage_id, allow_uploads, created_at) VALUES ($1, $2, $3, $4, $5)`, ids.UUID(), id, l.storage, l.uploads, at)
	}
	clear("vdc_storage_policies", w.policies != nil)
	for _, p := range w.policies {
		b.Queue(`INSERT INTO vdc_storage_policies (id, vdc_id, policy_id, quota_mb, created_at) VALUES ($1, $2, $3, $4, $5)`, ids.UUID(), id, p.policy, p.quota, at)
	}
	if q := w.quota; q != nil {
		b.Queue(`INSERT INTO vdc_quotas (id, vdc_id, max_vcpus, max_ram_mb, max_storage_mb, max_vms, max_snapshots, max_backups, max_vnets, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (vdc_id) DO UPDATE SET (max_vcpus, max_ram_mb, max_storage_mb, max_vms, max_snapshots, max_backups, max_vnets, updated_at) = ($3, $4, $5, $6, $7, $8, $9, $10)`,
			ids.UUID(), id, q[0], q[1], q[2], q[3], q[4], q[5], q[6], at)
	}
	if err := tx.SendBatch(ctx, b).Close(); err != nil || !w.granted {
		return err
	}
	// Node gives every grant a new row, also those of a list that was not sent.
	images, blueprints := w.images, w.blueprint
	for column, wanted := range map[string]*[]string{"image_id": &images, "blueprint_id": &blueprints} {
		if *wanted != nil {
			continue
		}
		rows, _ := tx.Query(ctx, `SELECT `+column+` FROM catalog_grants WHERE vdc_id = $1 AND `+column+` IS NOT NULL`, id)
		have, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		*wanted = have
	}
	b = &pgx.Batch{}
	b.Queue(`DELETE FROM catalog_grants WHERE vdc_id = $1`, id)
	for _, i := range images {
		b.Queue(`INSERT INTO catalog_grants (id, image_id, vdc_id, created_by) VALUES ($1, $2, $3, $4)`, ids.CUID(), i, id, by)
	}
	for _, i := range blueprints {
		b.Queue(`INSERT INTO catalog_grants (id, blueprint_id, vdc_id, created_by) VALUES ($1, $2, $3, $4)`, ids.CUID(), i, id, by)
	}
	return tx.SendBatch(ctx, b).Close()
}

// checkDropped refuses to take a policy away while a guest of the vDC still has
// a disk on its storage, or when nobody can tell.
func (w wishes) checkDropped(ctx context.Context, k *api.Kit, v vdc.Details) error {
	if w.policies == nil {
		return nil
	}
	kept := []string{}
	for _, a := range w.policies {
		kept = append(kept, a.policy)
	}
	type policy struct{ Name, Storage string }
	rows, _ := k.DB.Query(ctx, `SELECT p.name, p.storage_id FROM vdc_storage_policies a JOIN storage_policies p ON p.id = a.policy_id WHERE a.vdc_id = $1 AND a.policy_id <> ALL ($2::text[]) ORDER BY a.created_at, a.id`, v.ID, kept)
	dropped, err := pgx.CollectRows(rows, pgx.RowToStructByPos[policy])
	if err != nil || len(dropped) == 0 {
		return err
	}
	conn, err := k.Loader.PVE(ctx, provider, v.Connection)
	if err != nil {
		return err
	}
	unsure := func(p policy, err error) error {
		k.Log.Error("cannot tell whether a storage policy is in use", "vdc", v.ID, "storage", p.Storage, "error", err)
		return api.Refuse(http.StatusServiceUnavailable, fmt.Sprintf(`Cannot tell whether VMs still hold volumes of storage policy "%s", because the cluster does not say what is on "%s". Try again later.`, p.Name, p.Storage))
	}
	type volume struct{ Content, VMID any }
	for _, p := range dropped {
		var volumes []volume
		err := errors.New("the vDC has no nodes")
		for _, node := range v.Nodes { // one that is up will do, the storage is shared
			if volumes, err = proxmox.Get[[]volume](ctx, k.Proxmox, conn, "/nodes/"+proxmox.Escape(node)+"/storage/"+proxmox.Escape(p.Storage)+"/content"); err == nil {
				break
			}
		}
		if err != nil {
			return unsure(p, err)
		}
		volumes = slices.DeleteFunc(volumes, func(o volume) bool { return o.Content != "images" && o.Content != "rootdir" })
		if len(volumes) == 0 {
			continue
		}
		members, err := poolMembers(ctx, k, conn, v.Pool)
		if err != nil && !vdcnet.Gone(err) {
			return unsure(p, err)
		}
		var holders []string
		for _, o := range volumes {
			id, ok := loose.Whole(o.VMID)
			if text := strconv.Itoa(id); ok && !slices.Contains(holders, text) && slices.ContainsFunc(members, func(m member) bool { return m.vmid == id }) {
				holders = append(holders, text)
			}
		}
		if len(holders) > 0 {
			return conflict(`Cannot remove storage policy "%s": VMs %s still hold volumes on "%s"`, p.Name, strings.Join(holders, ", "), p.Storage)
		}
	}
	return nil
}
