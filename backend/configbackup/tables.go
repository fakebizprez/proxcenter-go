package configbackup

import "slices"

// table is one that an operator would have to fill by hand after losing the
// database. History, sessions, licenses, the identity of the installation and
// known SSH host keys are left out.
type table struct {
	name string
	// exported limits the rows in a file, and those a restore deletes.
	exported string
	// imported limits the rows of a file, for a table that points at one that is
	// not in it.
	imported string
	// kept are rows a restore changes instead of deleting them.
	kept string
	// after names tables this one needs without a foreign key, because of a
	// trigger.
	after []string
	// beside chooses rows k that stay beside those of the file, because they say what
	// is outside of this database.
	beside string
}

type section struct {
	key    string
	tables []table
}

func plain(names ...string) (out []table) {
	for _, name := range names {
		out = append(out, table{name: name})
	}
	return out
}

var knownPermission = "permission_id IN (SELECT id FROM rbac_permissions)"

// The lists of a guest that the file does not know are still in Proxmox, and somebody has
// to look after them. See docs/guest-walls.md.
const newerGuest = "NOT EXISTS (SELECT 1 FROM guest_walls g WHERE g.connection_id = k.connection_id AND g.vmid = k.vmid)"

// A public address that a guest may use stays also when the file knows the guest: its card
// may be newer.
const newerClaim = "(" + newerGuest + " OR k.who_kind = 'public-address')"

// So it is with an address that a tenant took after the file was made, and with its card at
// a guest. Those of a balancer go with it, because nobody could give them back then. See
// docs/public-addresses.md.
const (
	newerAddress = `k.busy AND k.owner_kind = '' AND EXISTS (SELECT 1 FROM vdcs v WHERE v.id = k.vdc_id) AND EXISTS (SELECT 1 FROM public_ip_pools p WHERE p.id = k.pool_id)`
	newerCard    = `NOT k.owned AND NOT EXISTS (SELECT 1 FROM public_ips i WHERE i.id = k.ip_id AND (i.owner_kind <> '' OR i.given_back_at IS NOT NULL))`
)

// sections hold the tables of config-backup/tables.ts of Node, and those of the
// features Node does not have.
var sections = []section{
	{"connections", append(append([]table{{name: "Connection", after: []string{"tenants"}}},
		plain("ManagedHost", "provider_connections", "sdn_vlan_zones", "sdn_evpn_zones", "sdn_evpn_zone_members", "storage_policies", "datacenters", "connection_green_config", "node_green_config", "balancer_platforms", "balancer_templates")...),
		table{name: "license_mappings", imported: "license_id IN (SELECT id FROM licenses)"})},
	{"tenants", append(append([]table{{name: "tenants", kept: "id = 'default'"}}, // a trigger forbids to delete the provider
		plain("vdcs", "vdc_nodes", "vdc_storages", "vdc_iso_libraries", "vdc_quotas", "vdc_shared_bridges", "vdc_vnets", "vnet_firewall_waits", "vdc_vlan_pools", "vdc_storage_policies", "tenant_networks", "tenant_network_members", "vdc_subnets", "vdc_ipam_allocations",
			"tenant_cost_settings", "vdc_budgets", "meter_prices")...),
		append([]table{{name: "vdc_pbs_namespaces", after: []string{"Connection"}}, {name: "vdc_pbs_pve_storages"},
			{name: "vdc_walls"}, {name: "guest_walls", beside: newerGuest}, {name: "guest_wall_addresses", beside: newerClaim},
			// Neither the clusters nor the buckets are in a file, and a platform that has
			// databases stays whatever the file says.
			{name: "database_platforms", kept: "id IN (SELECT platform_id FROM databases)", imported: `cluster_id IN (SELECT id FROM kubernetes_clusters) AND target_id IN (SELECT id FROM backup_targets)
			AND NOT EXISTS (SELECT 1 FROM database_platforms p WHERE p.id <> r.id AND (p.cluster_id = r.cluster_id OR p.name = r.name))`},
			{name: "database_sizes", kept: "platform_id IN (SELECT platform_id FROM databases)", imported: "platform_id IN (SELECT id FROM database_platforms)"},
			{name: "database_grants", imported: "platform_id IN (SELECT id FROM database_platforms)"}},
			append(append(plain("dns_servers", "dns_grants", "dns_zones", "dns_freed", "dns_links"),
				table{name: "public_ip_pools"}, table{name: "public_ip_grants"}, table{name: "public_ips", exported: "busy", beside: newerAddress}, table{name: "public_ip_cards", beside: newerCard}),
				plain("balancer_limits", "balancers", "balancer_machines", "balancer_certificates")...)...)...)},
	{"access", slices.Concat(plain("users", "user_tenants", "user_totp_recovery_codes", "rbac_roles"),
		[]table{{name: "rbac_role_permissions", imported: knownPermission}, {name: "rbac_user_roles"}, {name: "rbac_user_permissions", imported: knownPermission}},
		plain("api_tokens", "api_token_mcp", "ldap_config", "oidc_config", "security_policies"))},
	{"catalog", plain("custom_images", "blueprints", "catalog_grants")},
	{"monitoring", plain("alert_rules", "alert_rule_owners", "alert_silences", "event_rules", "notification_channels", "report_schedules", "report_mailings", "compliance_profiles", "compliance_profile_checks", "compliance_risk_acceptances", "broadcast_messages", "sla_policies", "sla_maintenance_windows")},
	{"automation", plain("setting_records", "affinity_rule_records", "replication_jobs", "recovery_plans", "recovery_plan_guests", "restore_drill_schedules", "restore_drill_settings", "sflow_expected_agents",
		"replication_plans", "replication_guests", "site_plans", "drill_plans", "card_places", "zones", "zone_rules", "zone_guests")},
	{"general", append([]table{{name: "settings", exported: "key NOT IN ('syslog_orchestrator_cursor', 'templates.catalog.status', 'templates.catalog.builds')"}},
		plain("uploaded_assets", "tls_certificates", "DashboardLayout", "user_preferences", "favorites")...)},
}

// tables returns the tables of all sections.
func tables() (out []table) {
	for _, s := range sections {
		out = append(out, s.tables...)
	}
	return out
}

// Tables names the tables of a backup.
func Tables() (out []string) {
	for _, t := range tables() {
		out = append(out, t.name)
	}
	return out
}

// ordered puts every table after those it points at, and otherwise keeps the
// order.
func ordered(names []string, parents map[string][]string) []string {
	var out []string
	seen := map[string]bool{}
	var visit func(string)
	visit = func(name string) {
		if seen[name] || !slices.Contains(names, name) {
			return
		}
		seen[name] = true
		for _, p := range parents[name] {
			visit(p)
		}
		out = append(out, name)
	}
	for _, name := range names {
		visit(name)
	}
	return out
}
