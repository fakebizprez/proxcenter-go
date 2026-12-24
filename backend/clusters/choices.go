package clusters

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// scopeTenant returns the tenant whose choices a request is about: the caller's,
// or that of the virtual datacenter a provider administrator deploys into.
func scopeTenant(c *api.Call, connection string) (string, tenant.Infra, error) {
	if target := c.R.URL.Query().Get("targetVdcId"); target != "" {
		return TargetTenant(c, target, connection)
	}
	infra, err := c.Tenants.CallerInfra(c.Context(), c.TenantCaller(), tenant.Chosen(c.R))
	return c.Caller.Tenant, infra, err
}

// TargetTenant returns the tenant of the virtual datacenter that an
// administrator of the provider deploys into, and refuses anyone else.
func TargetTenant(c *api.Call, target, connection string) (string, tenant.Infra, error) {
	fail := func(status int, message string) (string, tenant.Infra, error) {
		return "", tenant.Infra{}, api.Refuse(status, message)
	}
	if c.Caller.Kind != principal.Session || c.Caller.Tenant != authz.DefaultTenant {
		return fail(http.StatusForbidden, "Only a provider administrator can target a tenant vDC.")
	}
	if err := c.CanGlobally("admin.settings"); err != nil {
		return "", tenant.Infra{}, err
	}
	var owner, on string
	err := c.DB.QueryRow(c.Context(), `SELECT v.tenant_id, v.connection_id FROM vdcs v JOIN tenants t ON t.id = v.tenant_id WHERE v.id = $1 AND v.enabled AND t.enabled AND t.id <> 'default'`, target).Scan(&owner, &on)
	if err == pgx.ErrNoRows {
		return fail(http.StatusNotFound, "This vDC does not exist or is disabled.")
	}
	if err != nil {
		return "", tenant.Infra{}, err
	}
	if on != connection {
		return fail(http.StatusBadRequest, "The target vDC is not on this connection.")
	}
	infra, err := c.Tenants.Infra(c.Context(), owner, "")
	if _, masked := infra.Mask(); err == nil && !masked {
		return "", tenant.Infra{}, fmt.Errorf("tenant %s has a virtual datacenter and owns whole clusters", owner)
	}
	return owner, infra, err
}

type subnet struct {
	CIDR       string   `json:"cidr"`
	Gateway    string   `json:"gateway"`
	DNSServers []string `json:"dnsServers"`
	ID         string   `json:"subnetId"`
}

// subnets returns the address ranges ProxCenter hands out on a connection, by
// the name Proxmox has for the network. The parts of a stretched network share
// one range.
func (k cluster) subnets() (map[string]*subnet, error) {
	rows, err := k.DB.Query(k.ctx, `SELECT n.pve_name, coalesce(shared.id, s.id), s.cidr, s.gateway, coalesce(s.dns_servers, '')
		FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id JOIN vdc_subnets s ON s.vnet_id = n.id
		LEFT JOIN tenant_network_members m ON m.vnet_id = n.id LEFT JOIN vdc_subnets shared ON shared.tenant_network_id = m.tenant_network_id
		WHERE v.connection_id = $1 AND v.enabled AND s.ipam_enabled ORDER BY n.created_at, n.id`, k.id)
	if err != nil {
		return nil, err
	}
	out := map[string]*subnet{}
	var name, dns string
	var s subnet
	_, err = pgx.ForEachRow(rows, []any{&name, &s.ID, &s.CIDR, &s.Gateway, &dns}, func() error {
		found := s
		found.DNSServers = append([]string{}, peerList(dns)...)
		out[name] = &found
		return nil
	})
	return out, err
}

type vlanPool struct {
	VDC, Bridge string
	Start, End  int
}

func (p vlanPool) String() string {
	if p.Start == p.End {
		return strconv.Itoa(p.Start)
	}
	return fmt.Sprintf("%d-%d", p.Start, p.End)
}

// vlanPools returns the VLANs the virtual datacenters hold on a connection,
// those of one tenant or, with "", of all.
func (k cluster) vlanPools(owner string) ([]vlanPool, error) {
	rows, err := k.DB.Query(k.ctx, `SELECT v.name, p.bridge, p.range_start, p.range_end FROM vdc_vlan_pools p JOIN vdcs v ON v.id = p.vdc_id WHERE v.connection_id = $1 AND ($2 = '' OR v.tenant_id = $2) ORDER BY p.range_start, p.id`, k.id, owner)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[vlanPool])
}

// networkChoices lists the networks a new guest can be put on.
func networkChoices(c *api.Call) error {
	id, node := c.Param("id"), c.R.URL.Query().Get("node")
	if node == "" {
		return api.Refuse(http.StatusBadRequest, "Missing node query param")
	}
	if _, err := reach(c, view, authz.Node(id, node)); err != nil {
		return err
	}
	owner, infra, err := scopeTenant(c, id)
	if err != nil {
		return err
	}
	k, known := cluster{Call: c, ctx: c.Context(), id: id}, false
	if err := c.DB.QueryRow(k.ctx, `SELECT EXISTS (SELECT 1 FROM "Connection" WHERE id = $1)`, id).Scan(&known); err != nil {
		return err
	}
	if !known || infra.Kind == tenant.MSP && !infra.Owned.Has(id) {
		return api.Refuse(http.StatusNotFound, "Connection not found")
	}
	var choices []row
	if scope, masked := infra.Mask(); masked {
		choices, err = k.tenantChoices(owner, scope.On(id))
	} else if k, err = load(c); err == nil {
		choices, err = k.wholeChoices(node, infra.Kind == tenant.Provider && c.CanGlobally("admin.settings.view") == nil)
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{choices})
}

// tenantChoices are the networks and shared bridges of a tenant's virtual
// datacenters.
func (k cluster) tenantChoices(owner string, mine *tenant.Cluster) ([]row, error) {
	out := []row{}
	subnets, err := k.subnets()
	if err != nil {
		return nil, err
	}
	rows, err := k.DB.Query(k.ctx, `SELECT n.pve_name, coalesce(n.display_name, n.pve_name), v.slug, v.id, coalesce(n.zone_name, v.sdn_zone_name, '')
		FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE v.tenant_id = $1 AND v.connection_id = $2 ORDER BY n.created_at, n.id`, owner, k.id)
	if err != nil {
		return nil, err
	}
	var name, shown, vdc, vdcID, zone string
	if _, err = pgx.ForEachRow(rows, []any{&name, &shown, &vdc, &vdcID, &zone}, func() error {
		if mine.VNets.Has(name) {
			out = append(out, row{"kind": "vnet", "name": name, "displayName": shown, "vdc": vdc, "vdcId": vdcID, "zone": zone, "subnet": subnets[name]})
		}
		return nil
	}); err != nil || len(mine.SharedBridges) == 0 {
		return out, err
	}

	rows, err = k.DB.Query(k.ctx, `SELECT b.bridge, b.label FROM vdc_shared_bridges b JOIN vdcs v ON v.id = b.vdc_id WHERE v.tenant_id = $1 AND v.connection_id = $2 ORDER BY b.created_at, b.id`, owner, k.id)
	if err != nil {
		return nil, err
	}
	labels := map[string]*string{}
	var bridge string
	var label *string
	if _, err = pgx.ForEachRow(rows, []any{&bridge, &label}, func() error { labels[bridge] = label; return nil }); err != nil {
		return nil, err
	}
	pools, err := k.vlanPools(owner)
	if err != nil {
		return nil, err
	}
	for _, bridge := range mine.SharedBridges.Sorted() {
		ranges, trunks := [][2]int{}, []row{}
		for _, p := range pools {
			if p.Bridge == bridge {
				ranges = append(ranges, [2]int{p.Start, p.End})
				trunks = append(trunks, row{"value": p.String(), "source": "vdc"})
			}
		}
		out = append(out, row{"kind": "shared", "name": bridge, "label": labels[bridge], "vlanRanges": ranges, "trunkVlans": trunks})
	}
	return out, nil
}

// wholeChoices are all bridges of a node and all networks of the cluster, for
// those who see whole clusters.
func (k cluster) wholeChoices(node string, seesPools bool) ([]row, error) {
	subnets, err := k.subnets()
	if err != nil {
		return nil, err
	}
	var pools []vlanPool
	if seesPools {
		if pools, err = k.vlanPools(""); err != nil {
			return nil, err
		}
	}
	var (
		work                 sync.WaitGroup
		ifaces, vnets, zones []row
	)
	work.Go(func() { ifaces, _, err = k.rows("/nodes/" + proxmox.Escape(node) + "/network") })
	work.Go(func() { vnets, _, _ = k.rows("/cluster/sdn/vnets") }) // not there without SDN
	work.Go(func() { zones, _, _ = k.rows("/cluster/sdn/zones") })
	work.Wait()
	if err != nil {
		return nil, err
	}
	out := []row{}
	for _, r := range ifaces {
		if !isBridge(r) {
			continue
		}
		b := row{"kind": "bridge", "name": r["iface"], "type": r["type"], "vlanAware": r["type"] == "OVSBridge" || aware(r), "trunkVlans": trunks(text(r["iface"]), ifaces, zones, vnets, pools)}
		if mtu, ok := loose.Numeric(r["mtu"]); ok && mtu > 0 {
			b["mtu"] = mtu
		}
		if at := address(r); at != "" {
			b["cidr"] = at
		}
		if comments := strings.TrimSpace(text(r["comments"])); comments != "" {
			b["comments"] = comments
		}
		if isolated(r, ifaces) {
			b["isolated"] = true
		}
		out = append(out, b)
	}
	for _, v := range vnets {
		n := row{"kind": "vnet", "name": v["vnet"], "displayName": first(v["alias"], v["vnet"]), "vdc": "*", "vdcId": nil, "subnet": subnets[text(v["vnet"])]}
		if zone, ok := v["zone"]; ok {
			n["zone"] = zone
		}
		out = append(out, n)
	}
	return out, nil
}

func aware(r row) bool {
	n, _ := loose.Numeric(r["bridge_vlan_aware"])
	return n == 1
}

// address returns the address the host has on an interface, IPv4 first.
func address(r row) string {
	for _, key := range []string{"cidr", "cidr6", "address", "address6"} {
		if s := strings.TrimSpace(text(r[key])); s != "" {
			return s
		}
	}
	return ""
}

// isolated reports whether nothing outside the host is on a bridge: it has no
// port, and the host has no address on it or on a VLAN of it.
func isolated(r row, ifaces []row) bool {
	for _, key := range []string{"bridge_ports", "ovs_ports"} {
		if s := strings.TrimSpace(text(r[key])); s != "" && s != "none" {
			return false
		}
	}
	name := text(r["iface"])
	return name != "" && address(r) == "" && !slices.ContainsFunc(ifaces, func(o row) bool {
		return (text(o["vlan-raw-device"]) == name || strings.HasPrefix(text(o["iface"]), name+".")) && address(o) != ""
	})
}

var (
	vlanRange = regexp.MustCompile(`^([0-9]+)(?:-([0-9]+))?$`)
	between   = regexp.MustCompile(`[\s,;]+`)
)

func isVLANRange(s string) bool {
	m := vlanRange.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	start, _ := strconv.Atoi(m[1])
	end := start
	if m[2] != "" {
		end, _ = strconv.Atoi(m[2])
	}
	return start >= 1 && end <= 4094 && start <= end
}

// trunks lists the VLANs known on a bridge: those it carries, those the host
// uses, the networks of SDN zones on it, and what virtual datacenters hold.
func trunks(bridge string, ifaces, zones, vnets []row, pools []vlanPool) []row {
	out, seen := []row{}, map[[3]string]bool{}
	add := func(value, source, label string) {
		if key := [3]string{source, value, label}; isVLANRange(value) && !seen[key] {
			seen[key] = true
			v := row{"value": value, "source": source}
			if label != "" {
				v["label"] = label
			}
			out = append(out, v)
		}
	}
	if at := slices.IndexFunc(ifaces, func(r row) bool { return text(r["iface"]) == bridge }); at >= 0 && aware(ifaces[at]) {
		for _, value := range between.Split(loose.Text(ifaces[at]["bridge_vids"]), -1) {
			add(value, "bridge", "")
		}
	}
	for _, r := range ifaces {
		if r["type"] != "vlan" {
			continue
		}
		name, on, id := text(r["iface"]), "", ""
		if dot := strings.LastIndex(name, "."); dot >= 0 {
			on, id = name[:dot], name[dot+1:]
		}
		if s := loose.Text(r["vlan-raw-device"]); s != "" {
			on = s
		}
		if s := loose.Text(r["vlan-id"]); s != "" {
			id = s
		}
		if on == bridge {
			add(id, "iface", name)
		}
	}
	for _, v := range vnets {
		if slices.ContainsFunc(zones, func(z row) bool {
			return z["type"] == "vlan" && z["bridge"] == bridge && loose.Text(z["zone"]) == loose.Text(v["zone"])
		}) {
			add(loose.Text(v["tag"]), "sdn", text(or(v["alias"], v["vnet"])))
		}
	}
	for _, p := range pools {
		if p.Bridge == bridge {
			add(p.String(), "vdc", p.VDC)
		}
	}
	return out
}
