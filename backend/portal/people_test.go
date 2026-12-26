package portal_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
)

// fieldSays checks what stands at a field of a form.
func fieldSays(s *portaltest.Stage, p *portaltest.Page, field, text string) *portaltest.Page {
	s.Helper()
	if !regexp.MustCompile(`id="` + field + `-e">[^<]*` + regexp.QuoteMeta(text)).MatchString(p.HTML) {
		s.Errorf("the field %q does not say %q: %s", field, text, p)
	}
	return p
}

const people = "/portal/people"

func TestPeoplePage(t *testing.T) {
	s := portaltest.New(t)

	s.Run("who is there", func(s *portaltest.Stage) {
		s.Exec(`UPDATE users SET name = NULL, last_login_at = '2026-12-01T10:00:00' WHERE id = 'viewer'`, `UPDATE users SET totp_enabled = true WHERE id = 'operator'`)
		s.Person("idle", "acme", "")
		s.Exec(`UPDATE users SET enabled = false WHERE id = 'idle'`)
		b := s.As(portaltest.Admin)
		page := b.Open("/portal").Follow("People").Is(200).At(people).Has("5 people in Acme GmbH", "admin@example.test, you", "Tenant Operator", "Tenant Admin in Production", "1 December 2026", "Switched off", "No role").
			Lacks("neighbor@", "owner@", "root@", "provider@").Offers("Invite somebody")
		if n := strings.Count(page.Text, "viewer@example.test"); n != 1 {
			s.Errorf("somebody without a name is there %d times: %s", n, page)
		}
		b.Open(people+"?q=OPERATOR").Has("1 of 5 people in Acme GmbH", "operator@").Lacks("viewer@")
		b.Open(people + "?q=nobody").Has("Nobody fits")

		// The roles that somebody can have here, and what they allow.
		page.Has("Read-only access with console to assigned VMs", "Tenant Viewer").Lacks("Super Admin", "Provider Admin", "VM Admin", "Kubernetes Project Owner")
		page = page.Follow("Tenant Viewer").Is(200).At(people+"/roles/role_tenant_viewer").Has("View VMs and their details", "viewer@example.test").Lacks("Create a VM", "operator@", "“View VMs")
		page.Follow("viewer@example.test").At(people + "/members/viewer")

		s.As(portaltest.Neighbor).Open(people).Has("1 person in Beta AG").Lacks("Acme", "admin@example.test")
		for _, who := range []string{portaltest.Operator, portaltest.Viewer, portaltest.OneVDC} {
			b := s.As(who)
			for _, entry := range b.Open("/portal").Menu() {
				if entry == "People" {
					s.Errorf("%s has People in the menu", who)
				}
			}
			b.Open(people).Is(403).Has("Your role does not allow this", "(admin.users.view)").Lacks("admin@example.test")
			b.Open(people + "/members/admin").Is(403).Lacks("admin@example.test")
		}
		s.As(portaltest.Provider).Open(people).At("/portal")
	})

	s.Run("one person", func(s *portaltest.Stage) {
		admin := s.As(portaltest.Admin)
		page := admin.Open(people).Follow("Operator").Is(200).At(people+"/members/operator").Has("operator@example.test", "With a password that is kept here", "Tenant Operator", "The whole tenant", "only the provider can take it off")
		page.Offers("Give a role", "Take away of Tenant Operator", "Set a password", "Switch it off", "Take out of the tenant").Withholds("Ask for one", "Take it off")

		// Nobody changes themselves here.
		admin.Open(people+"/members/admin").Is(200).Has("This is your own account.").Offers("Account").
			Withholds("Give a role", "Take away of Tenant Admin", "Set a password", "Switch it off", "Take out of the tenant", "Sign out everywhere")
		for _, path := range []string{"/roles/new", "/password", "/off", "/delete", "/sign-out"} {
			admin.Open(people+"/members/admin"+path).Is(403).Has("This is your own account", "Another administrator can do the rest.")
			admin.Post(people+"/members/admin"+path, "tenant", "acme", "name", portaltest.Mail(portaltest.Admin)).Is(403)
		}
		for _, who := range []string{portaltest.Neighbor, portaltest.Root, portaltest.Provider, "nobody"} {
			for _, path := range []string{"", "/roles/new", "/password", "/off", "/delete", "/sign-out"} {
				admin.Open(people + "/members/" + who + path).Is(404).Lacks(who + "@")
			}
		}
	})

	s.Run("roles", func(s *portaltest.Stage) {
		s.Person("ada", "acme", "")
		s.Exec(`UPDATE users SET name = 'Ada' WHERE id = 'ada'`)
		held := func(where string) int {
			s.Helper()
			return s.Count(`SELECT count(*) FROM rbac_user_roles WHERE user_id = 'ada' AND tenant_id = 'acme' AND ` + where)
		}
		b := s.As(portaltest.Admin)
		page := b.Open(people+"/members/ada").Has("cannot do anything yet").Follow("Give a role").Is(200).Has("Tenant Operator", "Day-to-day VM operations", "The whole tenant", "Production", "Staging").
			Lacks("Secret plans", "Super Admin", "VM Admin", "Kubernetes Project Owner")
		page = page.Press("Give it").Is(400).Has("Choose a role.")
		page = page.Press("Give it", "role", "role_tenant_operator", "where", portaltest.Production, "until", "2020-01-01").Is(422)
		fieldSays(s, page, "until", "Choose a day after today")
		if held("true") != 0 {
			s.Error("a role was given although the form was wrong")
		}
		day := time.Now().UTC().AddDate(0, 1, 0).Format(time.DateOnly)
		page = page.Press("Give it", "until", day).At(people+"/members/ada").Has("Ada has a new role in Production.", "Until")
		if held(`role_id = 'role_tenant_operator' AND scope_type = 'pool' AND scope_target = 'production' AND expires_at = '`+day+`'`) != 1 {
			s.Error("the role is not the one that was chosen")
		}
		s.As("ada").Open("/portal/machines").Has("web-01")
		page = page.Follow("Give a role").Press("Give it", "role", "role_tenant_operator", "where", portaltest.Production).Is(400).Has("They have this role there already.")
		page = page.Press("Give it", "role", "role_tenant_viewer", "where", "").At(people + "/members/ada").Has("Ada has a new role.")
		if held(`role_id = 'role_tenant_viewer' AND scope_type = 'inherit' AND expires_at IS NULL`) != 1 {
			s.Error("the role does not hold in the whole tenant")
		}
		b.Post(people+"/members/ada/roles/new", "tenant", "acme", "role", "role_tenant_viewer", "where", portaltest.Beta).Is(422)
		b.Post(people+"/members/ada/roles/new", "tenant", "acme", "role", "role_super_admin").Is(400).Has("not for your tenant")
		b.Post(people+"/members/ada/roles/new", "tenant", "acme", "role", "role_vm_admin").Is(400).Has("not for your tenant")
		if held("true") != 2 {
			s.Error("a role was given that nobody may give")
		}

		// Another one than the one that was shown is not taken away.
		question := page.Follow("Take away of Tenant Viewer").Is(200).Has("Take the role Tenant Viewer away from Ada?")
		s.Exec(`UPDATE rbac_user_roles SET role_id = 'role_tenant_admin' WHERE user_id = 'ada' AND role_id = 'role_tenant_viewer'`)
		question.Press("Take it away").Is(409).Has("Somebody changed this role meanwhile", "Nothing was changed.")
		if held(`role_id = 'role_tenant_admin'`) != 1 {
			s.Error("another role was taken away than the one on the page")
		}
		b.Open(people + "/members/ada").Follow("Take away of Tenant Admin").Press("Take it away").At(people + "/members/ada").Has("Ada does not have the role Tenant Admin any more.").Withholds("Take away of Tenant Admin")
		if held("true") != 1 {
			s.Error("the role is still there, or more than one went")
		}
		question.Press("Take it away").Is(404)

		// Those of others, or of the groups of an identity provider, or of the service
		// desk, are not on offer.
		s.Exec(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('oidc_x', 'ada', 'role_tenant_viewer', 'inherit', 'acme', now()), ('sd_1_acme', 'ada', 'role_tenant_admin', 'inherit', 'acme', now())`,
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at, expires_at) VALUES ('old', 'ada', 'role_k8s_viewer', 'inherit', 'acme', now(), '2020-01-01')`)
		s.Exec(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at, expires_at) VALUES ('gone', 'ada', 'role_tenant_operator', 'inherit', 'acme', now(), '2020-01-01')`)
		b.Open(people+"/members/ada").Has("Comes from their groups", "Given by the provider", "It has ended", "No end").Withholds("Take away of Tenant Viewer", "Take away of Tenant Admin")
		b.Open(people + "/members/ada/roles/sd_1_acme/delete").Is(409).Has("The provider gave this role")
		b.Open(people + "/members/ada/roles/" + "operator%2Facme%2Frole_tenant_operator%2Fglobal%2F" + "/delete").Is(404)
		// What has ended counts nowhere, and who has a role in two parts is one person.
		page = b.Open(people)
		for role, holders := range map[string]string{"Tenant Admin": "3", "Tenant Operator": "2", "Tenant Viewer": "2"} {
			if !regexp.MustCompile(role + `[^0-9]+ ` + holders + `\b`).MatchString(page.Text[strings.Index(page.Text, "What somebody can do in"):]) {
				s.Errorf("%s people do not have the role %s: %s", holders, role, page)
			}
		}
		page.Has("ada@example.test Tenant Admin, Tenant Operator in Production, Tenant Viewer Off")
		s.Exec(`UPDATE rbac_user_roles SET expires_at = '2020-01-01' WHERE user_id = 'ada'`)
		b.Open(people + "/roles/role_tenant_admin").Has("admin@example.test").Lacks("ada@example.test")
		s.Exec(`DELETE FROM rbac_user_roles WHERE user_id = 'ada'`)
	})

	s.Run("signing out", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		viewer := s.As(portaltest.Viewer)
		page := b.Open(people+"/members/viewer").Has("Signed in at 1 place").Follow("Sign out everywhere").Is(200).Has("has to sign in again", "Kubernetes")
		page.Press("Sign out everywhere").At(people+"/members/viewer").Has("viewer@example.test is signed out everywhere.", "Signed in nowhere").Withholds("Sign out everywhere")
		viewer.Open("/portal/account").At("/portal/sign-in?to=%2Fportal%2Faccount")
		b.Open("/portal/account").Is(200)
		s.Exec(`DELETE FROM sessions WHERE user_id = 'viewer'`)
	})

	s.Run("an account that is switched off", func(s *portaltest.Stage) {
		s.Person("ben", "acme", "role_tenant_viewer")
		keys := func() int { return s.Count(`SELECT count(*) FROM api_tokens WHERE created_by_user_id = 'ben'`) }
		key := func(id string) {
			s.Exec(fmt.Sprintf(`INSERT INTO api_tokens (id, tenant_id, name, token_hash, token_prefix, scopes, created_by_user_id, created_at, updated_at) VALUES ('%[1]s', 'acme', 'shop <%[1]s>', '%[1]s', 'pxc_%[1]s', '[]', 'ben', now(), now())`, id))
		}
		key("k1")
		b, ben := s.As(portaltest.Admin), s.As("ben")
		page := b.Open(people+"/members/ben").Follow("Switch it off").Is(200).Has("cannot sign in", "shop <k1>")
		page = page.Press("Switch it off").At(people+"/members/ben").Has("Ben cannot sign in any more.", "Switched off")
		ben.Open("/portal/account").At("/portal/sign-in?to=%2Fportal%2Faccount")
		if keys() != 1 {
			s.Error("the keys are gone, and nobody asked for that")
		}
		page = page.Press("Switch it on").At(people+"/members/ben").Has("Ben can sign in again.", "Can sign in")
		page.Follow("Switch it off").Press("Switch it off", "keys", "delete").Has("Their access keys are deleted.")
		if keys() != 0 {
			s.Error("the keys are still there")
		}
	})

	s.Run("a password", func(s *portaltest.Stage) {
		s.Person("cleo", "acme", "role_tenant_viewer")
		b := s.As(portaltest.Admin)
		const next = "a password of the admin"
		page := b.Open(people + "/members/cleo").Follow("Set a password").Is(200)
		page = page.Press("Set it", "password", next, "repeat", "something else").Is(422).Lacks(next)
		fieldSays(s, page, "repeat", "These two are not the same.")
		page = page.Press("Set it", "password", "short", "repeat", "short").Is(400)
		fieldSays(s, page, "password", "At least 8 characters.")
		page.Press("Set it", "password", next, "repeat", next).At(people+"/members/cleo").Has("Cleo has a new password.", "change it").Lacks(next)
		s.Nobody().Open("/portal/sign-in").Press("Sign in", "email", portaltest.Mail("cleo"), "password", next).At("/portal")

		// Who can do more than the administrator is not theirs to take over.
		s.Exec(`INSERT INTO rbac_roles (id, name, is_system, tenant_id, created_at, updated_at) VALUES ('strong', 'Strong', false, 'acme', now(), now())`,
			`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('strong', 'node.manage')`)
		s.Give("cleo", "acme", "strong", "global", "")
		b.Open(people+"/members/cleo").Follow("Set a password").Press("Set it", "password", next, "repeat", next).Is(403).Has("They may do more than you", "Nothing was changed.")
		s.Exec(`UPDATE users SET auth_provider = 'oidc' WHERE id = 'cleo'`)
		b.Open(people + "/members/cleo").Has("Through an identity provider").Withholds("Set a password")
		b.Open(people + "/members/cleo/password").Is(409).Has("sign in elsewhere")

		// Nor can they give such a role, and the form does not offer it.
		b.Open(people + "/members/cleo/roles/new").Lacks("Strong").Has("Roles that can do more than you are not in this list.")
		b.Post(people+"/members/viewer/roles/new", "tenant", "acme", "role", "strong").Is(403).Has("This gives more than you may do yourself.", "“Manage nodes")
	})

	s.Run("out of the tenant", func(s *portaltest.Stage) {
		s.Person("dan", "acme", "role_tenant_viewer")
		s.Person("eve", "acme", "role_tenant_viewer")
		s.Join("eve", "beta")
		s.Give("eve", "beta", "role_tenant_viewer", "global", "")
		s.Exec(`INSERT INTO api_tokens (id, tenant_id, name, token_hash, token_prefix, scopes, created_by_user_id, created_at, updated_at) VALUES ('d1', 'acme', 'nightly', 'd1', 'pxc_d1', '[]', 'dan', now(), now())`)
		b := s.As(portaltest.Admin)
		page := b.Open(people+"/members/dan").Follow("Take out of the tenant").Is(200).Has("Take Dan out of Acme GmbH?", "nightly", "is deleted")
		page = page.Press("Take them out", "name", "dan").Is(422).Has("This is another address. Nothing was changed.")
		page.Press("Take them out", "name", portaltest.Mail("dan"), "keys", "delete").At(people).Has("dan@example.test is not in Acme GmbH any more.", "Their access keys are deleted.")
		if n := s.Count(`SELECT (SELECT count(*) FROM users WHERE id = 'dan') + (SELECT count(*) FROM api_tokens WHERE id = 'd1')`); n != 0 {
			s.Error("the account or its key is still there")
		}

		// The account of somebody who is in another tenant too stays, and only its
		// owner and the provider change it.
		page = b.Open(people + "/members/eve").Lacks("Beta")
		page.Follow("Switch it off").Press("Switch it off").Is(403).Has("This account is in other tenants too", "Nothing was changed.").Lacks("Beta")
		page.Follow("Set a password").Press("Set it", "password", "long enough for it", "repeat", "long enough for it").Is(403).Has("This account is in other tenants too")
		page.Follow("Take out of the tenant").Press("Take them out", "name", portaltest.Mail("eve")).At(people).Has("eve@example.test is not in Acme GmbH any more.")
		if n := s.Count(`SELECT count(*) FROM user_tenants WHERE user_id = 'eve' AND tenant_id = 'beta'`); n != 1 {
			s.Error("she is out of the other tenant too")
		}
		page.Follow("Take out of the tenant").Is(404)
	})

	s.Run("an account of the service desk", func(s *portaltest.Stage) {
		s.Person("desk", "acme", "")
		s.Exec(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('sd_9_acme', 'desk', 'role_tenant_viewer', 'inherit', 'acme', now())`,
			`INSERT INTO rbac_service_desk_assignments (id, user_id, role_id, all_tenants, tenant_ids, granted_at) VALUES ('9', 'desk', 'role_tenant_viewer', false, '{acme}', now())`)
		page := s.As(portaltest.Admin).Open(people + "/members/desk").Has("Given by the provider")
		page.Follow("Switch it off").Press("Switch it off").Is(403).Has("the service desk of the provider", "Nothing was changed.")
		page.Follow("Take out of the tenant").Press("Take them out", "name", portaltest.Mail("desk")).Is(403).Has("the service desk of the provider")
	})

	s.Run("the second factor of others", func(s *portaltest.Stage) {
		s.Person("finn", "acme", "role_tenant_viewer")
		s.Exec(`UPDATE users SET totp_enabled = true WHERE id = 'finn'`)
		admin := s.As(portaltest.Admin)
		for _, path := range []string{"/second-factor/off", "/second-factor/ask"} {
			admin.Open(people + "/members/finn" + path).Is(403).Has("Only the provider can do this")
			admin.Post(people+"/members/finn"+path, "tenant", "acme").Is(403)
		}
		admin.Post(people+"/members/finn/second-factor/free", "tenant", "acme").Is(403).Has("Only the provider can do this")

		root := s.As(portaltest.Root)
		root.Open("/portal/tenants").Press("Enter of Acme GmbH")
		page := root.Open(people + "/members/finn").Has("You are a guest in Acme GmbH").Follow("Take it off").Is(200).Has("password alone").Press("Take it off").At(people + "/members/finn").Has("The second factor of Finn is off.")
		s.As("finn").Open("/portal").Is(200)
		page = page.Follow("Ask for one").Is(200).Has("signed out").Press("Ask for one").At(people+"/members/finn").Has("They have to set one up", "Do not ask for it")
		s.Nobody().Open("/portal/sign-in").Press("Sign in", "email", portaltest.Mail("finn"), "password", portaltest.Password).At("/portal/second-factor")
		page.Press("Do not ask for it").At(people + "/members/finn").Offers("Ask for one")
		if n := s.Count(`SELECT count(*) FROM audit_logs WHERE action IN ('2fa_disabled', '2fa_required_for_user', '2fa_requirement_cleared') AND user_id = 'root' AND resource_id = 'finn'`); n != 3 {
			s.Errorf("%d rows of three changes", n)
		}
	})

	s.Run("a tenant with a cluster of its own", func(s *portaltest.Stage) {
		s.Person("gil", "racks", "")
		b := s.As(portaltest.Owner)
		page := b.Open(people).Is(200).Has("2 people in Racks Ltd").Follow("Gil").Follow("Give a role").Is(200).Has("In the app you can give a role for a part of the tenant.").Lacks("Production")
		page.Press("Give it", "role", "role_tenant_viewer").Has("Gil has a new role.")
	})
}

// TestManyPeople has more than fit on one page.
func TestManyPeople(t *testing.T) {
	s := portaltest.New(t)
	s.Exec(`INSERT INTO users (id, email, name, role, created_at, updated_at) SELECT 'p' || n, 'p' || n || '@example.test', 'Person ' || lpad(n::text, 3, '0'), 'user', now(), now() FROM generate_series(1, 70) n`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT 'p' || n, 'acme', true, now() FROM generate_series(1, 70) n`)
	page := s.As(portaltest.Admin).Open(people).Has("74 people in Acme GmbH", "Person 001").Lacks("Person 070")
	page.Follow("Next").Is(200).Has("Person 070", "51", "74").Lacks("Person 001").Follow("Previous").Has("Person 001")
}
