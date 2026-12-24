package harness

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func init() {
	scenarios["users"] = users()
	scenarios["users-change"] = usersChange()
	scenarios["users-tenants"] = usersTenants()
	scenarios["users-delete"] = usersDelete()
	for _, name := range []string{"users", "users-change", "users-tenants", "users-delete"} {
		licensed[name] = true
	}
}

// apiToken is a token made with SQL. Its secret is pxc_ and the name.
type apiToken struct {
	name, tenant, creator string
	scopes                []string
	account               string // the service account it acts as
}

func (a apiToken) secret() string { return "pxc_" + a.name + "_harness_secret" }

func (a apiToken) add(t testing.TB, s *Side) {
	h := hmac.New(sha256.New, []byte(appSecret))
	h.Write([]byte(a.secret()))
	scopes, _ := json.Marshal(a.scopes)
	sql(`INSERT INTO api_tokens (id, tenant_id, name, token_prefix, token_hash, scopes, created_by_user_id, created_by_email, service_account_id, created_at, updated_at)
		SELECT 'token ' || $1::text, $2, $1::text, $3, $4, $5::text::jsonb, id, email, nullif($7::text, ''),
			now() - interval '1 day' + (SELECT count(*) FROM api_tokens) * interval '1 second', now() FROM users WHERE id = $6 OR ($6 = 'admin' AND email = 'admin@example.test')`,
		a.name, a.tenant, a.secret()[:12], hex.EncodeToString(h.Sum(nil)), string(scopes), a.creator, a.account)(t, s)
}

// robot adds a service account without a grant.
func robot(id, tenant string) func(testing.TB, *Side) {
	return idBefore(
		sql(`INSERT INTO users (id, tenant_id, email, name, role, auth_provider, service_account, enabled, created_at, updated_at)
			VALUES ($1::text, $2, $1::text || '@service-account.invalid', initcap($1::text), 'user', 'service_account', true, true, now(), now())`, id, tenant),
		sql(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, $2, true, now())`, id, tenant))
}

// member adds a user to one more tenant.
func member(user, tenant string) func(testing.TB, *Side) {
	return sql(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, $2, false, now() + interval '1 second')`, user, tenant)
}

// adminID makes {{admin}} the id of the first administrator.
func adminID(t testing.TB, s *Side) {
	var id string
	if err := s.DB.QueryRow(t.Context(), `SELECT id FROM users WHERE email = 'admin@example.test'`).Scan(&id); err != nil {
		t.Error(err)
	}
	s.variables["admin"] = id
}

var (
	helen = idPerson{id: "helen", grants: []string{"admin.users"}}
	// pat has the permission on one connection only.
	pat = idPerson{id: "pat", grants: []string{"admin.users@connection:c1"}}
)

func users() []Step {
	const path = "/api/v1/users"
	reader := apiToken{name: "reader", tenant: "default", creator: "helen", scopes: []string{"users:read"}}
	writer := apiToken{name: "writer", tenant: "default", creator: "helen", scopes: []string{"users:create"}}
	other := apiToken{name: "othere", tenant: "default", creator: "admin", scopes: []string{"inventory:read"}}
	toms := apiToken{name: "tomers", tenant: "acme", creator: "tom", scopes: []string{"users:read"}}
	gone := apiToken{name: "gonest", tenant: "default", creator: "vera", scopes: []string{"users:read"}}
	add := func(name, as string, body any, status int) Step { return idSend(name, as, "POST", path, body, status) }
	body := func(email string) obj { return obj{"email": email, "password": password, "name": "New"} }
	steps := start([]idPerson{helen, vera, tom, mia, pat}, member("mia", "vapor"), robot("robot", "default"), robot("tomsbot", "acme"),
		reader.add, writer.add, other.add, toms.add, gone.add)
	return append(steps,
		idGet("visitor lists users", "", path, 401),
		idGet("viewer lists users", "vera", path, 403),
		idGet("a grant on one connection", "pat", path, 403),
		idGet("list as user administrator", "helen", path, 200).prepared(sql(`UPDATE users SET created_at = '2026-01-01'::timestamp + length(id) * interval '1 day' + ascii(id) * interval '1 hour'`)),
		idGet("list as super admin", "admin", path, 200),
		idGet("list as tenant administrator", "tom", path, 200),
		idGet("list with a token", "", path, 200).token(reader.secret()),
		idGet("list with a token of a tenant", "", path, 200).token(toms.secret()),
		idGet("list with a token without the scope", "", path, 403).token(other.secret()),
		idGet("list without a database", "helen", path, 500).lost(),

		idGet("visitor reads a user", "", path+"/mia", 401),
		idGet("viewer reads a user", "vera", path+"/mia", 403),
		idGet("a grant on one connection for a user", "pat", path+"/mia", 403),
		idGet("read a user", "helen", path+"/mia", 200),
		idGet("read a super admin", "helen", path+"/{{admin}}", 404).prepared(adminID),
		idGet("read a super admin as one", "admin", path+"/{{admin}}", 200),
		idGet("read nobody", "helen", path+"/nobody", 404),
		idGet("read a service account", "helen", path+"/robot", 404),
		idGet("read a member of the tenant", "tom", path+"/mia", 200),
		idGet("read a user of another tenant", "tom", path+"/vera", 404),
		idGet("read with a token", "", path+"/mia", 200).token(reader.secret()),

		idGet("visitor reads the tokens of a user", "", path+"/tom/api-tokens", 401),
		idGet("viewer reads the tokens of a user", "vera", path+"/tom/api-tokens", 403),
		idGet("tokens of a user", "helen", path+"/helen/api-tokens", 200),
		idGet("tokens in the tenant", "tom", path+"/tom/api-tokens", 200),
		idGet("tokens of a user of another tenant", "tom", path+"/vera/api-tokens", 404),
		idGet("tokens of a super admin", "helen", path+"/{{admin}}/api-tokens", 404),
		idGet("tokens of a user with a token", "", path+"/tom/api-tokens", 0).token(reader.secret()),

		add("visitor adds a user", "", body("new@example.test"), 401),
		add("viewer adds a user", "vera", body("new@example.test"), 403),
		add("add without a password", "helen", obj{"email": "new@example.test"}, 400),
		add("add with a bad address", "helen", body("new@example"), 400),
		add("add with a short password", "helen", obj{"email": "new@example.test", "password": "1234567"}, 400),
		add("add in the domain of service accounts", "helen", body("New@Service-Account.invalid"), 400),
		add("add an address in use", "helen", body("VERA@example.test"), 400),
		add("add with an address that is no text", "helen", obj{"email": 5, "password": password}, 400),
		add("add with a password that is no text", "helen", obj{"email": "new@example.test", "password": 123456789}, 500).except(hiddenError...),
		add("add a user", "helen", body("New@Example.test"), 200),
		add("add to tenants", "helen", obj{"email": "two@example.test", "password": password, "tenantIds": []any{"vapor", "acme", "", 5}}, 200),
		add("add to no tenant", "helen", obj{"email": "three@example.test", "password": password, "tenantIds": []any{}}, 400),
		add("add to an unknown tenant", "helen", obj{"email": "three@example.test", "password": password, "tenantIds": []any{"acme", "nope"}}, 400),
		add("tenant administrator adds a user", "tom", obj{"email": "four@example.test", "password": password, "tenantIds": []any{"vapor"}}, 200),
		add("add with a token", "", body("five@example.test"), 200).token(writer.secret()),
		add("add with a token that only reads", "", body("six@example.test"), 403).token(reader.secret()),
	)
}

func usersChange() []Step {
	of := func(id string) string { return "/api/v1/users/" + id }
	writer := apiToken{name: "writer", tenant: "default", creator: "helen", scopes: []string{"users:write"}}
	miaA := apiToken{name: "mia_in", tenant: "acme", creator: "mia", scopes: []string{"inventory:read"}}
	miaB := apiToken{name: "mia_ou", tenant: "default", creator: "mia", scopes: []string{"inventory:read"}}
	patch := func(name, as, id string, body any, status int) Step {
		return idSend(name, as, "PATCH", of(id), body, status)
	}
	steps := start([]idPerson{helen, vera, tom, mia, pat}, robot("robot", "default"), member("mia", "vapor"), writer.add, miaA.add, miaB.add)
	return append(steps,
		patch("visitor changes a user", "", "vera", obj{"name": "V"}, 401),
		patch("viewer changes another user", "vera", "mia", obj{"name": "V"}, 403),
		patch("viewer enables the own account", "vera", "vera", obj{"enabled": true}, 403),
		patch("a grant on one connection", "pat", "vera", obj{"name": "V"}, 403),
		patch("change the own name", "vera", "vera", obj{"name": "Vera V"}, 200),
		patch("the same name again", "vera", "vera", obj{"name": "Vera V"}, 200),
		patch("nothing to change", "vera", "vera", obj{}, 400),
		patch("change a name", "helen", "vera", obj{"name": nil}, 200),
		patch("name and nothing known", "helen", "vera", obj{"nickname": "V"}, 400),
		patch("disable the own account", "helen", "helen", obj{"enabled": false}, 400),
		patch("change a super admin", "helen", "{{admin}}", obj{"name": "X"}, 404).prepared(adminID),
		patch("change nobody", "helen", "nobody", obj{"name": "X"}, 404),
		patch("change a service account", "helen", "robot", obj{"name": "X"}, 404),
		patch("change a user of another tenant", "tom", "vera", obj{"name": "X"}, 404),
		patch("change a user shared with another tenant", "tom", "mia", obj{"name": "X"}, 403),
		patch("send a shared user back unchanged", "tom", "mia", obj{"name": "Mia", "enabled": true}, 200),
		patch("short password", "helen", "vera", obj{"password": "1234567"}, 400),
		patch("emergency access that is no boolean", "helen", "vera", obj{"localLoginAllowed": "yes"}, 400),
		patch("emergency access without a super admin", "helen", "vera", obj{"localLoginAllowed": true}, 403),
		patch("emergency access", "admin", "vera", obj{"localLoginAllowed": true}, 200),
		patch("password of an account of an identity provider", "helen", "mia", obj{"password": "another-password"}, 403).prepared(sql(`UPDATE users SET auth_provider = 'oidc' WHERE id = 'mia'`)),
		patch("withdraw emergency access", "admin", "mia", obj{"localLoginAllowed": false}, 200).prepared(sql(`UPDATE users SET local_login_allowed = true WHERE id = 'mia'`)),
		patch("set a password", "helen", "vera", obj{"password": "another-password"}, 200).prepared(idKubectl("vera")).
			except("status", secTakeover, "body", secFollows, "database", secFollows),
		patch("disable and delete the tokens", "helen", "mia", obj{"enabled": false, "deleteApiTokens": true}, 200),
		patch("enable again", "helen", "mia", obj{"enabled": true}, 200),
		patch("token changes a name", "", "vera", obj{"name": "By token"}, 200).token(writer.secret()),
		patch("token sets a password", "", "vera", obj{"password": "another-password"}, 403).token(writer.secret()),
		patch("token changes its creator", "", "helen", obj{"name": "X"}, 403).token(writer.secret()),
		idSend("a body that is no JSON", "helen", "PATCH", of("vera"), nil, 500).with(func(s *Step) { s.Raw = "{" }).except(hiddenError...),
		patch("without a database", "helen", "vera", obj{"name": "X"}, 500).lost(),
	)
}

const hiddenText = "Node shows the text of an internal error. Go says less."

// hiddenError is for a change that fails with such a text.
var hiddenError = []string{"body.error", hiddenText, "database.audit_logs.added.0.error_message", hiddenText}

// escalation is a role that Node lets someone give without having its
// permissions. The answer, the row and its audit record all differ.
var escalation = []string{
	"status", "Node lets an administrator of users give any role that is not protected. In Go nobody gives a permission they do not hold.",
	"body", "Follows from the refusal.",
	"database", "Follows from the refusal.",
}

func usersTenants() []Step {
	of := func(id string) string { return "/api/v1/users/" + id }
	boss := idPerson{id: "boss", grants: []string{"role_provider_admin"}}
	nick := idPerson{id: "nick", tenant: "acme", grants: []string{"role_tenant_viewer"}}
	patch := func(name, as, id string, body any, status int) Step {
		return idSend(name, as, "PATCH", of(id), body, status)
	}
	custom := idBefore(
		sql(`INSERT INTO rbac_roles (id, name, is_system, tenant_id, audience, publish_all, default_scopes, created_at, updated_at) VALUES
			('r-legacy', 'Legacy', false, 'default', NULL, false, NULL, now(), now()), ('r-tenant', 'Offered', false, 'default', 'tenant', true, NULL, now(), now()),
			('r-desk', 'Desk', false, 'default', 'service_desk', true, NULL, now(), now()), ('r-nic', 'Nic', false, NULL, NULL, false, NULL, now(), now())`),
		sql(`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('r-legacy', 'vm.view'), ('r-tenant', 'vm.view'), ('r-desk', 'vm.view'), ('r-nic', 'vm.config.nic.mac')`))
	steps := start([]idPerson{helen, vera, tom, mia, boss, nick}, custom)
	return append(steps,
		patch("tenant administrator edits tenants", "tom", "mia", obj{"tenantIds": []any{"acme", "vapor"}}, 403),
		patch("tenant administrator spreads a role", "tom", "mia", obj{"roleId": "role_tenant_viewer"}, 403),
		patch("add a tenant", "helen", "mia", obj{"tenantIds": []any{"acme", "vapor"}}, 200),
		patch("the same tenants", "helen", "mia", obj{"tenantIds": []any{"vapor", "acme"}}, 200),
		patch("move to another tenant", "helen", "mia", obj{"tenantIds": []any{"vapor"}}, 200),
		patch("take the last tenant", "helen", "mia", obj{"tenantIds": []any{}}, 409),
		patch("take a tenant from a super admin", "admin", "{{admin}}", obj{"tenantIds": []any{"acme"}}, 403).prepared(adminID).
			except("database.user_tenants", "Node adds the new tenants and then refuses to take the old ones. Go makes all changes or none."),
		patch("add an unknown tenant", "helen", "mia", obj{"tenantIds": []any{"vapor", "nope"}}, 500).except(hiddenError...),

		patch("own role", "helen", "helen", obj{"roleId": "role_viewer"}, 400),
		patch("protected role", "boss", "nick", obj{"roleId": "role_super_admin"}, 403),
		patch("provider role in a tenant", "boss", "nick", obj{"roleId": "role_viewer"}, 400),
		patch("unknown role", "boss", "nick", obj{"roleId": "nope"}, 404),
		patch("role of the provider alone in a tenant", "boss", "nick", obj{"roleId": "r-legacy"}, 404),
		patch("service desk role", "boss", "nick", obj{"roleId": "r-desk"}, 404),
		patch("service desk role from a super admin", "admin", "nick", obj{"roleId": "r-desk"}, 400),
		patch("network identity role", "boss", "nick", obj{"roleId": "r-nic"}, 403),
		patch("network identity role from a super admin", "admin", "nick", obj{"roleId": "r-nic"}, 200),
		patch("published role", "boss", "nick", obj{"roleId": "r-tenant"}, 200),
		patch("tenant and role at once", "boss", "nick", obj{"roleId": "role_tenant_operator", "tenantIds": []any{"acme", "vapor"}}, 200),
		patch("role in the provider tenant", "boss", "vera", obj{"roleId": "role_operator"}, 200),
		patch("role with rights the caller does not have", "helen", "vera", obj{"roleId": "role_operator"}, 200).except(escalation...),
		patch("take every role", "boss", "nick", obj{"roleId": nil}, 200),
		patch("take every role with an empty name", "admin", "boss", obj{"roleId": ""}, 200),
		patch("demote the last super admin", "admin", "{{admin}}", obj{"roleId": "role_viewer"}, 400),
		patch("replace a protected role", "admin", "boss", obj{"roleId": "role_viewer"}, 200),
	)
}

func usersDelete() []Step {
	of := func(id string) string { return "/api/v1/users/" + id }
	writer := apiToken{name: "writer", tenant: "default", creator: "helen", scopes: []string{"users:delete"}}
	reader := apiToken{name: "reader", tenant: "default", creator: "helen", scopes: []string{"users:read"}}
	remove := func(name, as, id string, status int) Step { return idSend(name, as, "DELETE", of(id), nil, status) }
	extra := idPerson{id: "extra", tenant: "acme", grants: []string{"role_tenant_viewer", "vm.view"}}
	desk := idPerson{id: "desk", tenant: "acme", grants: []string{"role_tenant_viewer"}}
	steps := start([]idPerson{helen, vera, tom, mia, pat}, extra.add, desk.add, robot("robot", "default"), member("mia", "vapor"), writer.add, reader.add,
		apiToken{name: "veras1", tenant: "default", creator: "vera", scopes: []string{"inventory:read"}}.add,
		apiToken{name: "extras", tenant: "acme", creator: "extra", scopes: []string{"inventory:read"}}.add,
		sql(`INSERT INTO rbac_roles (id, name, is_system, tenant_id, audience, publish_all, created_at, updated_at) VALUES ('r-desk', 'Desk', false, 'default', 'service_desk', true, now(), now())`),
		sql(`INSERT INTO rbac_service_desk_assignments (id, user_id, role_id, all_tenants, tenant_ids, granted_at) VALUES ('sda1', 'desk', 'r-desk', true, '{}', now())`))
	return append(steps,
		remove("visitor deletes a user", "", "vera", 401),
		remove("viewer deletes a user", "vera", "mia", 403),
		remove("a grant on one connection", "pat", "mia", 403),
		remove("delete a super admin", "helen", "{{admin}}", 404).prepared(adminID),
		remove("delete nobody", "helen", "nobody", 404),
		remove("delete a service account", "helen", "robot", 404),
		remove("delete the own account", "helen", "helen", 400),
		remove("delete a user of another tenant", "tom", "vera", 404),
		remove("delete an account of the service desk", "tom", "desk", 403),
		remove("take a shared user out of the tenant", "tom", "mia", 200),
		remove("delete a user of the tenant with the tokens", "tom", "extra?deleteApiTokens=true", 200),
		remove("token that only reads", "", "vera", 403).token(reader.secret()),
		remove("token deletes its creator", "", "helen", 403).token(writer.secret()),
		remove("token deletes a user", "", "desk", 200).token(writer.secret()),
		remove("delete a user and keep the tokens", "helen", "vera", 200),
		remove("delete a user who is gone", "helen", "vera", 404),
		remove("without a database", "helen", "mia", 500).lost(),
	)
}
