package harness

import "testing"

func init() {
	for name, steps := range map[string][]Step{
		"rbac-reads": rbacReads(), "rbac-effective": rbacEffective(), "rbac-assignments": rbacAssignments(), "rbac-roles": rbacRoles(), "rbac-service-desk": rbacServiceDesk(),
	} {
		scenarios[name] = steps
		licensed[name] = true
	}
}

var (
	// rita reads roles, and ralf also grants what he holds.
	rita = idPerson{id: "rita", grants: []string{"admin.rbac.view"}}
	ralf = idPerson{id: "ralf", grants: []string{"admin.rbac", "vm.view", "vm.start@connection:c1", "vm.config@node:c1:pve1"}}
	// rory has the permission on one connection only.
	rory = idPerson{id: "rory", grants: []string{"admin.rbac@connection:c1"}}
)

// roles adds roles of every kind.
func roles(t testing.TB, s *Side) {
	sql(`INSERT INTO rbac_roles (id, name, description, is_system, tenant_id, audience, publish_all, default_scopes, widget_overrides, created_at, updated_at) VALUES
		('r-legacy', 'Legacy', 'Old', false, 'default', NULL, false, '[{"scopeType": "connection", "scopeTarget": "c1"}]', '{"hidden": ["w1"]}', now(), now()),
		('r-start', 'Start', NULL, false, 'default', NULL, false, NULL, NULL, now(), now()),
		('r-provider', 'Staff', NULL, false, 'default', 'provider', false, NULL, NULL, now(), now()),
		('r-tenant', 'Offered', NULL, false, 'default', 'tenant', false, NULL, NULL, now(), now()),
		('r-every', 'Everyone', NULL, false, 'default', 'tenant', true, NULL, NULL, now(), now()),
		('r-desk', 'Desk', NULL, false, 'default', 'service_desk', false, NULL, NULL, now(), now()),
		('r-acme', 'Own', NULL, false, 'acme', NULL, false, NULL, NULL, now(), now()),
		('r-nic', 'Nic', NULL, false, NULL, NULL, false, NULL, NULL, now(), now())`)(t, s)
	sql(`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('r-legacy', 'vm.view'), ('r-start', 'vm.start'), ('r-provider', 'vm.view'), ('r-tenant', 'vm.view'),
		('r-every', 'vm.view'), ('r-desk', 'vm.view'), ('r-acme', 'vm.view'), ('r-nic', 'vm.config.nic.mac')`)(t, s)
	sql(`INSERT INTO rbac_role_publications (role_id, tenant_id) VALUES ('r-tenant', 'acme'), ('r-desk', 'acme'), ('r-desk', 'vapor')`)(t, s)
}

// assignment gives a role by SQL, at a time of its own.
func assignment(id, user, role, scope, target, tenant string) func(testing.TB, *Side) {
	return sql(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at)
		SELECT $1, $2, $3, $4, nullif($5, ''), $6, now() + count(*) * interval '1 minute' FROM rbac_user_roles`, id, user, role, scope, target, tenant)
}

const openCatalog = "Node shows roles and permissions to everyone who is signed in. Go needs admin.rbac.view, see docs/security-fixes.md."

func rbacReads() []Step {
	const base = "/api/v1/rbac"
	reader := apiToken{name: "reader", tenant: "default", creator: "ralf", scopes: []string{"rbac:read"}}
	toms := apiToken{name: "tomers", tenant: "acme", creator: "tom", scopes: []string{"rbac:read"}}
	other := apiToken{name: "othere", tenant: "default", creator: "ralf", scopes: []string{"inventory:read"}}
	open := func(name, as, path string) Step {
		return idGet(name, as, base+path, 200).except("status", openCatalog, "body", "Follows from the refusal.")
	}
	desk := idBefore(roles,
		assignment("as-start", "vera", "r-start", "connection", "c1", "default"), assignment("as-legacy", "vera", "r-legacy", "inherit", "", "default"),
		assignment("as-old", "vera", "role_operator", "global", "", "default"), assignment("as-mia", "mia", "r-tenant", "global", "", "acme"),
		assignment("sd_sda1_acme", "mia", "r-desk", "inherit", "", "acme"), assignment("as-tag", "ralf", "r-legacy", "tag", "web", "default"),
		assignment("as-boss", "boss", "role_viewer", "global", "", "default"), assignment("as-nic", "rita", "r-nic", "storage", "c1:local", "default"),
		sql(`UPDATE rbac_user_roles SET expires_at = now() - interval '1 day' WHERE id = 'as-old'`),
		sql(`UPDATE rbac_user_roles SET granted_by = 'ralf', expires_at = '2099-01-01' WHERE id = 'as-start'`),
		sql(`UPDATE rbac_user_roles SET granted_at = '2026-01-01'::timestamp + ascii(id) * interval '1 hour' + ascii(substr(id, 4)) * interval '1 minute' + length(id) * interval '1 second' WHERE id !~ '^[A-Za-z0-9_-]{21}$'`),
		member("mia", "vapor"), reader.add, toms.add, other.add)
	boss := idPerson{id: "boss", grants: []string{"role_provider_admin"}}
	steps := start([]idPerson{rita, ralf, vera, tom, mia, rory}, boss.add, desk)
	catalogue := func(s Step) Step {
		return s.except("body.meta.total", oursAdded).ours(ourPermissions, "body.data", "body.categories.permissions")
	}
	return append(steps,
		idGet("visitor lists roles", "", base+"/roles", 401),
		open("viewer lists roles", "vera", "/roles"),
		open("a grant on one connection lists roles", "rory", "/roles"),
		idGet("list roles", "rita", base+"/roles", 200).ours(ourPermissions, "body.data.permissions"),
		idGet("list roles as super admin", "admin", base+"/roles", 200).ours(ourPermissions, "body.data.permissions"),
		idGet("list roles in a tenant", "tom", base+"/roles", 200).ours(ourPermissions, "body.data.permissions"),
		idGet("list roles with a token", "", base+"/roles", 200).token(reader.secret()).ours(ourPermissions, "body.data.permissions"),
		idGet("list roles with a token without the scope", "", base+"/roles", 403).token(other.secret()),
		idGet("list roles without a database", "rita", base+"/roles", 500).lost(),

		idGet("visitor reads a role", "", base+"/roles/r-legacy", 401),
		open("viewer reads a role", "vera", "/roles/r-legacy"),
		idGet("read a role", "rita", base+"/roles/r-legacy", 200),
		idGet("read a protected role", "rita", base+"/roles/role_super_admin", 404),
		idGet("read a protected role as super admin", "admin", base+"/roles/role_provider_admin", 200).ours(ourPermissions, "body.data.permissions"),
		idGet("read a role of another tenant", "rita", base+"/roles/r-acme", 404),
		idGet("read a role offered to the tenant", "tom", base+"/roles/r-tenant", 200),
		idGet("read a role of the provider from a tenant", "tom", base+"/roles/r-legacy", 404),
		idGet("read a role with a token", "", base+"/roles/r-tenant", 200).token(toms.secret()),
		idGet("read an unknown role", "rita", base+"/roles/nope", 404),

		idGet("visitor lists permissions", "", base+"/permissions", 401),
		open("viewer lists permissions", "vera", "/permissions"),
		catalogue(idGet("list permissions", "tom", base+"/permissions", 200)),
		catalogue(idGet("list permissions with a token", "", base+"/permissions", 200).token(reader.secret())),

		idGet("visitor lists assignments", "", base+"/assignments", 401),
		idGet("viewer lists assignments", "vera", base+"/assignments", 200),
		idGet("viewer lists the assignments of another user", "vera", base+"/assignments?user_id=ralf", 200),
		idGet("a grant on one connection lists assignments", "rory", base+"/assignments", 200),
		idGet("list assignments", "rita", base+"/assignments", 200),
		idGet("list assignments of a user", "rita", base+"/assignments?user_id=vera", 200),
		idGet("list assignments of a role", "rita", base+"/assignments?role_id=r-legacy", 200),
		idGet("list assignments of a protected role", "rita", base+"/assignments?role_id=role_provider_admin", 200),
		idGet("list assignments as super admin", "admin", base+"/assignments", 200),
		idGet("list assignments in a tenant", "tom", base+"/assignments", 200),
		idGet("list assignments with a token", "", base+"/assignments", 200).token(reader.secret()),
	)
}

func rbacEffective() []Step {
	const base = "/api/v1/rbac"
	boss := idPerson{id: "boss", grants: []string{"role_provider_admin"}}
	reader := apiToken{name: "reader", tenant: "default", creator: "ralf", scopes: []string{"rbac:read"}}
	steps := start([]idPerson{rita, ralf, vera, tom, mia}, boss.add, roles, reader.add,
		assignment("as-start", "vera", "r-start", "connection", "c1", "default"), assignment("as-legacy", "vera", "r-legacy", "inherit", "", "default"),
		assignment("as-node", "vera", "role_vm_user", "node", "c1:pve1", "default"), assignment("sd_sda1_acme", "mia", "r-desk", "inherit", "", "acme"),
		assignment("as-old", "vera", "role_operator", "global", "", "default"), sql(`UPDATE rbac_user_roles SET expires_at = now() - interval '1 day' WHERE id = 'as-old'`),
		sql(`INSERT INTO rbac_user_permissions (id, user_id, permission_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('direct', 'vera', 'vm.start', 'tag', 'web', 'default', now())`))
	const vm = "resource_type=vm&resource_id=c1:pve1:qemu:100"
	hiddenUser := "Node tells an administrator of roles about any user. Go hides protected users, and users of other tenants from a customer."
	rights := []string{"body.data.permissions", "body.data.permission_details"}
	return append(steps,
		idGet("visitor reads own rights", "", base+"/effective", 401),
		idGet("own rights", "vera", base+"/effective", 200),
		idGet("own rights on a machine", "vera", base+"/effective?"+vm, 200),
		idGet("own rights on another machine", "vera", base+"/effective?resource_type=vm&resource_id=c2:pve1:qemu:100", 200),
		idGet("own rights on a storage", "vera", base+"/effective?resource_type=storage&resource_id=c1:local", 200),
		idGet("own rights as super admin", "admin", base+"/effective", 200).ours(ourPermissions, rights...),
		idGet("own rights in a tenant", "mia", base+"/effective", 200).ours(ourViews, rights...),
		idGet("rights of another user", "vera", base+"/effective?user_id=ralf", 403),
		idGet("rights of another user as a reader of roles", "rita", base+"/effective?user_id=ralf", 403),
		idGet("rights of another user as administrator of roles", "ralf", base+"/effective?user_id=vera", 200),
		idGet("rights of nobody", "ralf", base+"/effective?user_id=nobody", 404),
		idGet("rights of a protected user", "ralf", base+"/effective?user_id=boss", 200).except("status", hiddenUser, "body", "Follows from the refusal."),
		idGet("rights of a protected user as super admin", "admin", base+"/effective?user_id=boss", 200).ours(ourPermissions, rights...),
		idGet("rights of a member", "tom", base+"/effective?user_id=mia", 200).ours(ourViews, rights...),
		idGet("rights of a user of another tenant", "tom", base+"/effective?user_id=vera", 200).except("status", hiddenUser, "body", "Follows from the refusal."),
		idGet("own rights with a token", "", base+"/effective", 401).token(reader.secret()),
		idGet("own rights without a database", "vera", base+"/effective", 500).lost(),

		idGet("visitor reads an assignment", "", base+"/assignments/as-legacy", 401),
		idGet("read the own assignment", "vera", base+"/assignments/as-legacy", 200),
		idGet("viewer reads the assignment of another user", "mia", base+"/assignments/as-legacy", 404),
		idGet("read an assignment", "rita", base+"/assignments/as-start", 200),
		idGet("read an assignment of a protected user", "rita", base+"/assignments/boss role_provider_admin", 404).with(func(s *Step) { s.Path = base + "/assignments/boss%20role_provider_admin" }),
		idGet("read an assignment of another tenant", "tom", base+"/assignments/as-start", 404),
		idGet("read an assignment of a tenant", "tom", base+"/assignments/sd_sda1_acme", 200),
		idGet("read an unknown assignment", "rita", base+"/assignments/nope", 404),
		idGet("read an assignment with a token", "", base+"/assignments/as-start", 200).token(reader.secret()),
	)
}

func rbacAssignments() []Step {
	const path = "/api/v1/rbac/assignments"
	writer := apiToken{name: "writer", tenant: "default", creator: "ralf", scopes: []string{"rbac:write"}}
	reader := apiToken{name: "reader", tenant: "default", creator: "ralf", scopes: []string{"rbac:read"}}
	give := func(name, as string, body obj, status int) Step { return idSend(name, as, "POST", path, body, status) }
	patch := func(name, as, id string, body obj, status int) Step {
		return idSend(name, as, "PATCH", path+"/"+id, body, status)
	}
	revoke := func(name, as, id string, status int) Step {
		return idSend(name, as, "DELETE", path+"/"+id, nil, status)
	}
	boss := idPerson{id: "boss", grants: []string{"role_provider_admin"}}
	steps := start([]idPerson{ralf, vera, tom, rory}, boss.add, mia.add, roles, robot("robot", "default"), writer.add, reader.add,
		assignment("as-one", "vera", "r-start", "connection", "c1", "default"), assignment("as-nic", "vera", "r-nic", "connection", "c1", "default"),
		assignment("as-acme", "mia", "r-tenant", "global", "", "acme"), assignment("sd_sda1_acme", "mia", "r-desk", "inherit", "", "acme"),
		assignment("as-del", "vera", "r-legacy", "tag", "x", "default"), assignment("as-del2", "vera", "r-legacy", "tag", "y", "default"))
	to := func(user, role string, more ...any) obj {
		o := obj{"user_id": user, "role_id": role}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return o
	}
	return append(steps,
		give("visitor gives a role", "", to("vera", "r-legacy"), 401),
		give("viewer gives a role", "vera", to("mia", "r-legacy"), 403),
		give("a grant on one connection", "rory", to("vera", "r-legacy"), 403),
		give("give without a role", "ralf", obj{"user_id": "vera"}, 400),
		give("give to oneself", "ralf", to("ralf", "r-legacy"), 400),
		give("give a protected role", "ralf", to("vera", "role_super_admin"), 404),
		give("give to a protected user", "ralf", to("boss", "r-legacy"), 404),
		give("give an unknown role", "ralf", to("vera", "nope"), 404),
		give("give a network identity role", "ralf", to("vera", "r-nic"), 403),
		give("give super admin to a service account", "admin", to("robot", "role_super_admin"), 400),
		give("give on an unknown scope", "ralf", to("vera", "r-legacy", "scope_type", "planet"), 400),
		give("give on a connection without naming it", "ralf", to("vera", "r-legacy", "scope_type", "connection"), 400),
		give("give on an unknown Kubernetes cluster", "ralf", to("vera", "r-legacy", "scope_type", "k8s_cluster", "scope_target", "k9"), 400),
		give("give to nobody", "ralf", to("nobody", "r-legacy"), 404),
		give("give to someone outside the tenant", "ralf", to("mia", "r-legacy"), 400),
		give("give in an unknown tenant", "ralf", to("mia", "r-tenant", "tenant_id", "nope"), 404),
		give("give", "ralf", to("vera", "r-legacy", "expires_at", "2099-01-01T00:00:00Z"), 201),
		give("give again", "ralf", to("vera", "r-legacy"), 400),
		give("give what is held there", "ralf", to("vera", "r-start", "scope_type", "node", "scope_target", "c1:pve1"), 201),
		give("give what is not held there", "ralf", to("vera", "r-start", "scope_type", "global", "scope_target", "ignored"), 201).except(escalation...),
		give("give in a tenant", "ralf", to("mia", "r-every", "tenant_id", "acme"), 201),
		give("tenant administrator gives", "tom", to("mia", "role_tenant_operator", "tenant_id", "vapor"), 201),
		give("tenant administrator gives a role of the provider", "tom", to("mia", "role_viewer"), 400),
		give("give an expiry that is no date", "ralf", to("vera", "r-legacy", "scope_type", "vm", "scope_target", "c1:pve1:qemu:7", "expires_at", "soon"), 500).except(hiddenError...),
		give("token gives a role", "", to("vera", "r-legacy", "scope_type", "tag", "scope_target", "t"), 201).token(writer.secret()),
		give("token gives a role to its creator", "", to("ralf", "r-legacy"), 400).token(writer.secret()),
		give("token that only reads", "", to("vera", "r-legacy"), 403).token(reader.secret()),

		patch("visitor changes", "", "as-one", obj{"scope_type": "global"}, 401),
		patch("viewer changes", "vera", "as-one", obj{"scope_type": "global"}, 403),
		patch("change an unknown one", "ralf", "nope", obj{"scope_type": "global"}, 404),
		patch("change nothing", "ralf", "as-one", obj{}, 400),
		patch("narrow", "ralf", "as-one", obj{"scope_type": "node", "scope_target": "c1:pve2"}, 200),
		patch("widen without holding it", "ralf", "as-one", obj{"scope_type": "global"}, 200).except(escalation...),
		patch("change the role and the expiry", "admin", "as-one", obj{"role_id": "r-legacy", "scope_type": "node", "scope_target": "c1:pve2", "expires_at": "2099-01-01"}, 200).except(
			"database.audit_logs.added.0.details", "Go refused to widen it before, so the old scope is another one.", "database.rbac_user_roles.removed.0", "Follows from the same refusal."),
		patch("widen a network identity role", "ralf", "as-nic", obj{"scope_type": "global"}, 403),
		patch("narrow a network identity role", "ralf", "as-nic", obj{"scope_type": "node", "scope_target": "c1:pve1"}, 200),
		patch("change one of the service desk", "tom", "sd_sda1_acme", obj{"scope_type": "global"}, 409),
		patch("change one of another tenant", "tom", "as-one", obj{"expires_at": nil}, 404),

		revoke("visitor revokes", "", "as-del", 401),
		revoke("viewer revokes", "vera", "as-del", 403),
		revoke("revoke the own role", "tom", "tom%20role_tenant_admin", 400),
		revoke("revoke one of the service desk", "tom", "sd_sda1_acme", 409),
		revoke("revoke", "ralf", "as-del", 200),
		revoke("revoke again", "ralf", "as-del", 404),
		revoke("revoke with a token", "", "as-del2", 200).token(writer.secret()),
		revoke("revoke in a tenant", "tom", "as-acme", 200),
	)
}

func rbacRoles() []Step {
	const path = "/api/v1/rbac/roles"
	add := func(name, as string, body obj, status int) Step { return idSend(name, as, "POST", path, body, status) }
	patch := func(name, as, id string, body obj, status int) Step {
		return idSend(name, as, "PATCH", path+"/"+id, body, status)
	}
	remove := func(name, as, id string, status int) Step {
		return idSend(name, as, "DELETE", path+"/"+id, nil, status)
	}
	steps := start([]idPerson{ralf, tom}, mia.add, vera.add, member("mia", "vapor"), roles,
		assignment("as-acme", "mia", "r-tenant", "global", "", "acme"), assignment("as-legacy", "vera", "r-legacy", "inherit", "", "default"),
		sql(`INSERT INTO rbac_service_desk_assignments (id, user_id, role_id, all_tenants, tenant_ids, granted_at) VALUES ('sda1', 'vera', 'r-desk', true, '{}', now())`),
		assignment("sd_sda1_acme", "vera", "r-desk", "inherit", "", "acme"), assignment("sd_sda1_vapor", "vera", "r-desk", "inherit", "", "vapor"),
		member("vera", "acme"), member("vera", "vapor"))
	return append(steps,
		add("visitor adds a role", "", obj{"name": "New"}, 401),
		add("administrator of roles adds a role", "ralf", obj{"name": "New"}, 403),
		add("tenant administrator adds a role", "tom", obj{"name": "New"}, 403),
		add("add without a name", "admin", obj{"name": "  "}, 400),
		add("add with default scopes that are no list", "admin", obj{"name": "New", "default_scopes": "all"}, 400),
		add("add with a default scope of an unknown type", "admin", obj{"name": "New", "default_scopes": []any{obj{"scopeType": "global"}}}, 400),
		add("add with a default scope without a target", "admin", obj{"name": "New", "default_scopes": []any{obj{"scope_type": "vm"}}}, 400),
		add("add for an unknown audience", "admin", obj{"name": "New", "audience": "all"}, 400),
		add("add with tenants but no audience", "admin", obj{"name": "New", "published_tenants": []any{"acme"}}, 400),
		add("add for the provider tenant", "admin", obj{"name": "New", "audience": "tenant", "published_tenants": []any{"default"}}, 400),
		add("add for an unknown tenant", "admin", obj{"name": "New", "audience": "tenant", "published_tenants": []any{"acme", "nope"}}, 400),
		add("add a name in use", "admin", obj{"name": " Legacy "}, 400),
		add("add above the ceiling", "admin", obj{"name": "New", "audience": "tenant", "publish_all": true, "permissions": []any{"vm.view", "node.manage", "automation.view", "vm.config.nic.mac"}}, 400),
		add("add with an unknown permission", "admin", obj{"name": "New", "permissions": []any{"nope"}}, 500).except(hiddenError...),
		add("add", "admin", obj{"name": " New ", "description": "Text", "color": "#fff", "permissions": []any{"vm.view", "vm.start", 5, "vm.view"},
			"widget_overrides": obj{"hidden": []any{" a ", "a", "", 3, "b"}}, "default_scopes": []any{obj{"scope_type": "tag", "scope_target": "web"}}}, 201),
		add("add with the least", "admin", obj{"name": "Least"}, 201),
		add("add for tenants", "admin", obj{"name": "Published", "audience": "service_desk", "published_tenants": []any{"acme", " vapor ", "acme"}, "permissions": []any{"vm.view"}}, 201),

		patch("visitor changes a role", "", "r-legacy", obj{"name": "X"}, 401),
		patch("administrator of roles changes a role", "ralf", "r-legacy", obj{"name": "X"}, 403),
		patch("change an unknown role", "admin", "nope", obj{"name": "X"}, 404),
		patch("change a role of another tenant", "admin", "r-acme", obj{"name": "X"}, 404),
		patch("change a system role", "admin", "role_viewer", obj{"name": "X"}, 400),
		patch("hide widgets of a system role", "admin", "role_viewer", obj{"widget_overrides": obj{"hidden": []any{"w"}}}, 200),
		patch("show them again", "admin", "role_viewer", obj{"widget_overrides": nil}, 200),
		patch("publish a system role", "admin", "role_viewer", obj{"audience": "tenant"}, 400),
		patch("change a role", "admin", "r-legacy", obj{"name": "Legacy 2", "description": nil, "color": "#000", "permissions": []any{"vm.stop"}, "default_scopes": []any{}}, 200),
		patch("change to a name in use", "admin", "r-legacy", obj{"name": "Start"}, 400),
		patch("publish a legacy role", "admin", "r-legacy", obj{"audience": "tenant", "published_tenants": []any{"acme"}}, 200),
		patch("take it back", "admin", "r-legacy", obj{"audience": nil}, 400),
		patch("take a tenant away", "admin", "r-tenant", obj{"published_tenants": []any{"vapor"}}, 409),
		patch("take a tenant away and confirm", "admin", "r-tenant", obj{"published_tenants": []any{"vapor"}, "confirm_revoke": true}, 200),
		patch("above the ceiling", "admin", "r-tenant", obj{"permissions": []any{"node.manage"}}, 400),
		patch("change the audience of a service desk role in use", "admin", "r-desk", obj{"audience": "tenant"}, 400),
		patch("take a tenant from the service desk", "admin", "r-desk", obj{"published_tenants": []any{"acme"}, "confirm_revoke": true}, 200),
		patch("publish the service desk everywhere", "admin", "r-desk", obj{"publish_all": true}, 200),

		remove("visitor deletes a role", "", "r-start", 401),
		remove("administrator of roles deletes a role", "ralf", "r-start", 403),
		remove("delete a system role", "admin", "role_viewer", 400),
		remove("delete a role in use", "admin", "r-legacy", 400),
		remove("delete a role of the service desk in use", "admin", "r-desk", 400),
		remove("delete a role of another tenant", "admin", "r-acme", 404),
		remove("delete a role", "admin", "r-start", 200),
		remove("delete it again", "admin", "r-start", 404),
		remove("delete without a database", "admin", "r-nic", 500).lost(),
	)
}

func rbacServiceDesk() []Step {
	const path = "/api/v1/rbac/service-desk-assignments"
	boss := idPerson{id: "boss", grants: []string{"role_provider_admin"}}
	dora := idPerson{id: "dora", grants: nil}
	dirk := idPerson{id: "dirk", grants: []string{"role_viewer"}}
	add := func(name, as string, body obj, status int) Step { return idSend(name, as, "POST", path, body, status) }
	patch := func(name, as, id string, body obj, status int) Step {
		return idSend(name, as, "PATCH", path+"/"+id, body, status)
	}
	remove := func(name, as, id string, status int) Step {
		return idSend(name, as, "DELETE", path+"/"+id, nil, status)
	}
	steps := start([]idPerson{ralf, vera, tom, rory, boss}, dora.add, dirk.add, roles,
		sql(`INSERT INTO rbac_roles (id, name, is_system, tenant_id, audience, publish_all, created_at, updated_at) VALUES
			('r-dnic', 'Desk nic', false, 'default', 'service_desk', true, now(), now()), ('r-dstart', 'Desk start', false, 'default', 'service_desk', true, now(), now())`),
		sql(`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('r-dnic', 'vm.config.nic.mac'), ('r-dstart', 'vm.start')`),
		sql(`INSERT INTO tenants (id, slug, name, operating_model, enabled, created_at, updated_at) VALUES ('off', 'off', 'Off', 'msp', false, now(), now())`))
	saved := func(s Step, name string) Step { s.Save = map[string]string{name: "data.id"}; return s }
	return append(steps,
		idGet("visitor lists", "", path, 401),
		idGet("viewer lists", "vera", path, 403),
		idGet("tenant administrator lists", "tom", path, 403),
		idGet("a grant on one connection lists", "rory", path, 403),
		idGet("list none", "ralf", path, 200),
		add("visitor adds", "", obj{"user_id": "dora", "role_id": "r-desk"}, 401),
		add("viewer adds", "vera", obj{"user_id": "dora", "role_id": "r-desk"}, 403),
		add("tenant administrator adds", "tom", obj{"user_id": "dora", "role_id": "r-desk"}, 403),
		add("add without a role", "ralf", obj{"user_id": "dora"}, 400),
		add("add for oneself", "ralf", obj{"user_id": "ralf", "role_id": "r-desk"}, 400),
		add("add for nobody", "ralf", obj{"user_id": "nobody", "role_id": "r-desk"}, 404),
		add("add for a protected user", "ralf", obj{"user_id": "boss", "role_id": "r-desk"}, 404),
		add("add a role that is not for the service desk", "ralf", obj{"user_id": "dora", "role_id": "r-tenant"}, 404),
		add("add a network identity role", "ralf", obj{"user_id": "dora", "role_id": "r-dnic"}, 403),
		add("add with tenants that are no list", "ralf", obj{"user_id": "dora", "role_id": "r-desk", "all_tenants": false}, 400),
		add("add with no tenant", "ralf", obj{"user_id": "dora", "role_id": "r-desk", "all_tenants": false, "tenant_ids": []any{""}}, 400),
		add("add with a tenant the role is not for", "ralf", obj{"user_id": "dora", "role_id": "r-desk", "all_tenants": false, "tenant_ids": []any{"off", "acme"}}, 400),
		add("add with a bad expiry", "ralf", obj{"user_id": "dora", "role_id": "r-desk", "expires_at": "soon"}, 400),
		saved(add("add", "ralf", obj{"user_id": "dora", "role_id": "r-desk"}, 201), "sda"),
		add("add again", "ralf", obj{"user_id": "dora", "role_id": "r-desk"}, 409),
		add("add what is not held", "ralf", obj{"user_id": "dirk", "role_id": "r-dstart"}, 201).except(escalation...),
		saved(add("add for one tenant", "admin", obj{"user_id": "vera", "role_id": "r-dnic", "all_tenants": false, "tenant_ids": []any{"vapor", "vapor"}, "expires_at": "2099-01-01"}, 201), "nic"),
		idGet("list", "ralf", path, 200).prepared(sql(`UPDATE rbac_service_desk_assignments SET granted_at = now() + ascii(user_id) * interval '1 minute'`)).with(func(s *Step) { s.Name = "list them" }).except("body.data", "Go refused the assignment that ralf does not hold."),

		patch("visitor changes", "", "{{sda}}", obj{"all_tenants": true}, 401),
		patch("viewer changes", "vera", "{{sda}}", obj{"all_tenants": true}, 403),
		patch("change the own one", "admin", "{{nic}}", obj{"all_tenants": true}, 200),
		patch("widen a network identity role", "ralf", "{{nic}}", obj{"all_tenants": false, "tenant_ids": []any{"acme", "vapor"}}, 0),
		patch("narrow to one tenant", "ralf", "{{sda}}", obj{"all_tenants": false, "tenant_ids": []any{"acme"}}, 200),
		patch("change to a bad tenant", "ralf", "{{sda}}", obj{"tenant_ids": []any{"nope"}}, 400),
		patch("expire", "ralf", "{{sda}}", obj{"expires_at": "2020-01-01"}, 200),
		patch("change an unknown one", "ralf", "nope", obj{"all_tenants": true}, 404),

		remove("visitor removes", "", "{{sda}}", 401),
		remove("viewer removes", "vera", "{{sda}}", 403),
		remove("remove the own one", "vera", "{{nic}}", 403),
		remove("remove", "ralf", "{{sda}}", 200),
		remove("remove again", "ralf", "{{sda}}", 404),
		remove("remove a network identity role", "ralf", "{{nic}}", 200).except(
			"database.audit_logs.added.0.details.tenants_removed", "Node lists the tenants in whatever order the database returns them. Go sorts them."),
		idGet("list without a database", "ralf", path, 500).lostSilently(),
	)
}
