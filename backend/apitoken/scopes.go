package apitoken

import (
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// scope is a named set of permissions a token can carry.
type scope struct {
	id    string
	whole string // the wider scope this one is a part of
	flags int
	// Separated by spaces.
	permissions string
}

const (
	write = 1 << iota
	// adminData reads users, roles, tenants or provider settings, so the
	// creator must hold it, at creation and on each call.
	adminData
	// fleet reaches every connection, so a token limited to some cannot have it.
	fleet
	// providerOnly has routes that answer the provider's tenant only.
	providerOnly
)

// A part opens some of the routes of its whole scope.
var scopes = []scope{
	{"vms:read", "", 0, "vm.view"},
	{"nodes:read", "", 0, "node.view connection.view"},
	{"storage:read", "", 0, "storage.view storage.content"},
	{"backups:read", "", 0, "backup.view backup.job.view"},
	{"automation:read", "", 0, "automation.view"},
	{"alerts:read", "", 0, "alerts.view events.view"},
	{"reports:read", "", adminData, "reports.view"},
	{"tenants:read", "", adminData | providerOnly, "admin.tenants.view"},
	{"vdcs:read", "", adminData, "admin.settings.view vm.view sdn.vnet.view"},
	{"ipam:read", "", adminData, "sdn.vnet.view"},
	{"rbac:read", "", adminData, "admin.rbac.view"},
	{"users:read", "", adminData, "admin.users.view"},
	{"identity:read", "", adminData, "admin.apitokens.view admin.settings.view"},
	{"k8s:read", "", adminData | fleet, "k8s.view"},

	{"vms:power", "", write, "vm.view connection.view vm.start vm.stop vm.restart vm.suspend"},
	{"vms:write", "", write, "vm.view connection.view vm.create vm.clone vm.config"},
	{"vms:snapshot", "", write, "vm.view connection.view vm.snapshot"},
	{"vms:migrate", "", write, "vm.view connection.view vm.migrate"},
	{"vms:delete", "", write, "vm.view connection.view vm.delete"},
	{"vms:nic", "", write, "vm.view connection.view vm.config.nic.mac vm.config.nic.vlan"},
	{"backups:write", "", write, "backup.view connection.view backup.job.view backup.job.create backup.job.edit backup.job.delete backup.job.run vm.backup"},
	{"backups:restore", "", write, "backup.view connection.view vm.backup backup.restore"},
	{"backups:delete", "", write, "backup.view connection.view backup.delete"},
	{"storage:write", "", write, "storage.view storage.content storage.upload storage.delete connection.view connection.manage backup.view"},
	{"ha:write", "", write, "node.view connection.view node.manage connection.manage"},
	{"pools:write", "", write, "connection.view connection.manage"},
	{"network:write", "", write, "node.view connection.view node.network connection.manage sdn.vnet.view sdn.vnet.create sdn.vnet.edit sdn.vnet.delete"},
	{"firewall:write", "", write, "node.view connection.view node.manage"},
	{"vdcs:write", "", write | adminData | fleet | providerOnly, "admin.settings.view admin.settings.vdcs vm.view sdn.vnet.view"},
	{"tenants:write", "", write | adminData | fleet | providerOnly, "admin.tenants.view admin.tenants"},
	{"users:write", "", write | adminData | fleet, "admin.users.view admin.users"},
	{"rbac:write", "", write | adminData | fleet, "admin.rbac.view admin.rbac"},
	{"identity:write", "", write | adminData | fleet, "admin.apitokens.view admin.apitokens admin.settings.view admin.settings.identity"},
	{"k8s:write", "", write | fleet, "k8s.view k8s.manage k8s.namespaces"},
	{"k8s:provision", "", write | fleet, "k8s.view k8s.provision"},

	{"storage:upload", "storage:write", write, "storage.view storage.content storage.upload connection.view"},
	{"storage:config", "storage:write", write, "storage.view storage.content connection.view connection.manage backup.view"},
	{"storage:delete", "storage:write", write, "storage.view storage.content storage.delete connection.view"},
	{"vdcs:manage", "vdcs:write", write | adminData | fleet | providerOnly, "admin.settings.view admin.settings.vdcs"},
	{"vdcs:evpn", "vdcs:write", write | adminData | fleet | providerOnly, "admin.settings.view admin.settings.vdcs"},
	{"vdcs:policies", "vdcs:write", write | adminData | fleet | providerOnly, "admin.settings.view admin.settings.vdcs"},
	{"vdcs:delete", "vdcs:write", write | adminData | fleet | providerOnly, "admin.settings.view admin.settings.vdcs"},
	{"tenants:manage", "tenants:write", write | adminData | fleet | providerOnly, "admin.tenants.view admin.tenants"},
	{"tenants:members", "tenants:write", write | adminData | fleet | providerOnly, "admin.tenants.view admin.tenants"},
	{"tenants:delete", "tenants:write", write | adminData | fleet | providerOnly, "admin.tenants.view admin.tenants"},
	{"users:create", "users:write", write | adminData | fleet, "admin.users.view admin.users"},
	{"users:update", "users:write", write | adminData | fleet, "admin.users.view admin.users"},
	{"users:delete", "users:write", write | adminData | fleet, "admin.users.view admin.users"},
	{"rbac:assign", "rbac:write", write | adminData | fleet, "admin.rbac.view admin.rbac"},
	{"rbac:revoke", "rbac:write", write | adminData | fleet, "admin.rbac.view admin.rbac"},
	{"identity:accounts", "identity:write", write | adminData | fleet, "admin.apitokens.view admin.apitokens"},
	{"identity:tokens", "identity:write", write | adminData | fleet, "admin.apitokens.view admin.apitokens"},
	{"identity:idp", "identity:write", write | adminData | fleet, "admin.settings.view admin.settings.identity"},
}

// allScopes has those of Node first, which is the order people see.
var allScopes = slices.Concat(scopes, ownScopes)

var scopesByID = func() map[string]scope {
	m := make(map[string]scope, len(allScopes))
	for _, s := range allScopes {
		m[s.id] = s
	}
	return m
}()

// is reports whether the scope has any of the flags. An unknown scope has none.
func is(id string, flags int) bool { return scopesByID[id].flags&flags != 0 }

func scopeIDs(keep func(scope) bool) []string { return idsOf(allScopes, keep) }

func idsOf(list []scope, keep func(scope) bool) []string {
	var ids []string
	for _, s := range list {
		if keep(s) {
			ids = append(ids, s.id)
		}
	}
	return ids
}

// expand returns the permissions of the scopes, sorted. An unknown scope adds
// nothing.
func expand(ids []string) []string {
	var out []string
	for _, id := range ids {
		out = append(out, strings.Fields(scopesByID[id].permissions)...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Carries reports whether a token with these scopes has scope id, by itself or
// through the whole scope it is a part of.
func Carries(carried []string, id string) bool {
	whole := scopesByID[id].whole
	return slices.Contains(carried, id) || whole != "" && slices.Contains(carried, whole)
}

// Offered lists the scopes a token of this tenant and these connections could
// have, whoever makes it.
func Offered(tenant string, connections principal.Connections) []string {
	return scopeIDs(func(s scope) bool {
		return (connections.All || s.flags&fleet == 0) && (tenant == authz.DefaultTenant || s.flags&providerOnly == 0)
	})
}
