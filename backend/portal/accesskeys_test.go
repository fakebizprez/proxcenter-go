package portal_test

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
)

const keys = "/portal/access-keys"

// selfService lets a tenant make its own keys.
func selfService(s *portaltest.Stage, tenants ...string) {
	s.Helper()
	for _, t := range tenants {
		s.Exec(`UPDATE tenants SET api_self_service = true WHERE id = '` + t + `'`)
	}
}

func TestAccessKeysPage(t *testing.T) {
	s := portaltest.New(t)
	furnish(s)

	s.Run("only when the provider lets them", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		if slices.Contains(b.Open("/portal").Menu(), "Access keys") {
			s.Error("the menu offers what the routes refuse")
		}
		b.Open(keys).Is(403).Has("Your provider makes the access keys of your tenant").Lacks("New token")
	})
	selfService(s, "acme", "beta", "racks")

	s.Run("who may", func(s *portaltest.Stage) {
		s.As(portaltest.Admin).Open("/portal").Follow("Access keys").Is(200).At(keys).Has("There is no token yet", "There is no service account yet", "New token")
		s.As(portaltest.Owner).Open("/portal").Follow("Access keys").Is(200).Has("New token")
		s.Exec(`INSERT INTO users (id, tenant_id, email, name, role, auth_provider, service_account, enabled, created_at, updated_at) VALUES ('theirs', 'beta', 'theirs@service-account.invalid', 'secret-bot', 'viewer', 'service_account', true, true, now(), now())`,
			`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('theirs', 'beta', true, now())`)
		for _, who := range []string{portaltest.Operator, portaltest.Viewer, portaltest.OneVDC} {
			b := s.As(who)
			if slices.Contains(b.Open("/portal").Menu(), "Access keys") {
				s.Errorf("the menu of %s offers what the routes refuse", who)
			}
			for _, path := range []string{"", "/tokens/new", "/accounts/new"} {
				b.Open(keys + path).Is(403).Has("Your role does not allow this")
			}
			b.Post(keys+"/tokens/new", "tenant", "acme", "name", "mine", "read", "vms:read").Is(403).Lacks("pxc_")
			b.Post(keys+"/accounts/new", "tenant", "acme", "name", "mine").Is(403)
		}
		if s.Count(`SELECT count(*) FROM api_tokens`)+s.Count(`SELECT count(*) FROM users WHERE service_account AND tenant_id = 'acme'`) != 0 {
			s.Error("somebody made a key who may not")
		}
	})

	s.Run("a token", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		page := b.Open(keys).Follow("New token").At(keys+"/tokens/new").Has("Machines", "vms:read", "Start and stop machines", "Databases").Lacks("tenants:read", "k8s:", "network:write")
		page = page.Press("Make it", "read", "vms:read").Is(400).Has("Give it a name.")
		if form := page.Form("Make it"); form.Get("read") != "vms:read" {
			s.Errorf("the form forgot what was chosen: %v", form)
		}
		b.Open(keys+"/tokens/new").Press("Make it", "name", "deploy").Is(400).Has("Choose at least one thing that it may do.")
		if n := s.Count(`SELECT count(*) FROM api_tokens`); n != 0 {
			s.Errorf("%d tokens were made", n)
		}
		// One that nobody of the tenant can have is refused, whatever the form says.
		b.Post(keys+"/tokens/new", "tenant", "acme", "name", "deploy", "read", "tenants:read").Is(400).Lacks("pxc_")
		b.Post(keys+"/tokens/new", "tenant", "acme", "name", "deploy", "change", "network:write").Is(403).Has("You cannot give away what you may not do yourself").Lacks("pxc_")
		page.Press("Make it", "name", "deploy <1>", "description", "For the pipeline", "read", "vms:read", "change", "vms:power", "days", "30").Is(200).Has("deploy <1>", "pxc_")
		if n := s.Count(`SELECT count(*) FROM api_tokens WHERE tenant_id = 'acme' AND name = 'deploy <1>' AND scopes = '["vms:read", "vms:power"]' AND created_by_user_id = 'admin' AND expires_at - created_at BETWEEN interval '29 days' AND interval '31 days'`); n != 1 {
			s.Errorf("%d tokens as they were asked for", n)
		}
		list := b.Open(keys).Has("deploy <1>", "admin@example.test", "vms:read, vms:power", "Never")
		one := list.Follow("deploy <1>").Is(200).Has("For the pipeline", "Read: Machines", "Start and stop machines", "Give it a new secret").Lacks("pxc_" + strings.Repeat("x", 5))
		page = one.Follow("Delete the token").Has("Delete deploy <1>?", "stops working at once")
		page.Press("Delete the token", "name", "deploy").Is(422)
		if s.Count(`SELECT count(*) FROM api_tokens`) != 1 {
			s.Error("the token is gone")
		}
		// Nobody else reaches it.
		id := strings.TrimPrefix(one.Address, keys+"/tokens/")
		neighbor := s.As(portaltest.Neighbor)
		neighbor.Open(one.Address).Is(404).Lacks("deploy")
		neighbor.Post(one.Address+"/delete", "tenant", "beta", "name", "deploy <1>").Is(404)
		neighbor.Post(one.Address+"/renew", "tenant", "beta").Is(404).Lacks("pxc_")
		s.As(portaltest.Viewer).Post(one.Address+"/delete", "tenant", "acme", "name", "deploy <1>").Is(403)
		s.As(portaltest.Viewer).Post(one.Address+"/renew", "tenant", "acme").Is(403).Lacks("pxc_")
		if s.Count(`SELECT count(*) FROM api_tokens WHERE id = '`+id+`'`) != 1 {
			s.Error("the token is gone")
		}
		page.Press("Delete the token", "name", "deploy <1>").At(keys).Has("The token deploy <1> is deleted.", "There is no token yet")
		if s.Count(`SELECT count(*) FROM api_tokens`) != 0 {
			s.Error("the token is still there")
		}
	})

	s.Run("a token that the server refuses", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		b.Open(keys+"/tokens/new").Press("Make it", "name", "old-one", "read", "vms:read").Is(200)
		bot := b.Open(keys+"/accounts/new").Press("Make it", "name", "night-bot").Is(200).Address
		b.Open(bot+"/roles").Press("Give it", "role_id", "role_tenant_viewer").Is(200)
		b.Open(bot).Follow("New token").Press("Make it", "name", "nightly", "read", "vms:read").Is(200)
		renews := func(name, why string) {
			s.Helper()
			page := b.Open(keys).Has(why).Follow(name).Is(200).Has(why).Lacks("Works Give", "Give it a new secret")
			if strings.Contains(page.Text, name+" Works") {
				s.Errorf("the page says that %s works: %s", name, page)
			}
			before := s.Count(`SELECT count(DISTINCT token_hash) FROM api_tokens WHERE updated_at = created_at`)
			b.Open(page.Address + "/renew").Is(409).Lacks("Give it a new secret")
			b.Post(page.Address+"/renew", "tenant", "acme").Is(409).Lacks("pxc_")
			if s.Count(`SELECT count(DISTINCT token_hash) FROM api_tokens WHERE updated_at = created_at`) != before {
				s.Errorf("%s got a secret that opens nothing", name)
			}
		}
		b.Open(keys).Lacks("Revoked", "Ended", "Its account is switched off")
		s.Exec(`UPDATE api_tokens SET revoked_at = now() WHERE name = 'old-one'`)
		renews("old-one", "Revoked")
		s.Exec(`UPDATE api_tokens SET revoked_at = NULL, expires_at = now() - interval '1 day' WHERE name = 'old-one'`)
		renews("old-one", "Ended")
		b.Open(keys).Follow("nightly").Has("nightly Works")
		b.Open(bot).Press("Switch it off").Is(200).Has("Its account is switched off")
		renews("nightly", "Its account is switched off")
		b.Open(bot).Press("Switch it on").Is(200).Lacks("Its account is switched off")
		b.Open(keys).Follow("nightly").Has("nightly Works", "Give it a new secret")
		s.Exec(`DELETE FROM api_tokens`, `DELETE FROM users WHERE service_account AND tenant_id = 'acme'`)
	})

	s.Run("a service account", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		page := b.Open(keys).Follow("New service account").At(keys + "/accounts/new")
		page = page.Press("Make it", "name", "").Is(400).Has("Give it a name.")
		page = page.Press("Make it", "name", "backup-bot", "description", "Asks for backups at night").Is(200).Has("The service account backup-bot is there.", "Asks for backups at night", "It has no role yet, so it may do nothing.")
		at := page.Address
		b.Open(keys+"/accounts/new").Press("Make it", "name", "Backup-Bot").Is(409).Has("There is a service account of this name already.")
		// Without a role no token can do anything.
		page.Follow("New token").Has("backup-bot has no role yet").Lacks("Make it")
		page = page.Follow("Give it a role").Has("Tenant Viewer", "Tenant Operator").Lacks("Provider", "Kubernetes")
		page = page.Press("Give it", "role_id", "role_tenant_viewer").At(at).Has("backup-bot is Tenant Viewer now.").Lacks("It has no role yet")
		page = page.Follow("New token").Has("New token for backup-bot", "vms:read").Lacks("vms:power")
		page.Press("Make it", "name", "nightly", "read", "vms:read").Is(200).Has("pxc_")
		if n := s.Count(`SELECT count(*) FROM api_tokens t JOIN users u ON u.id = t.service_account_id WHERE t.name = 'nightly' AND u.name = 'backup-bot'`); n != 1 {
			s.Errorf("%d tokens of the account", n)
		}
		page = b.Open(keys).Has("backup-bot", "Tenant Viewer", "nightly").Follow("backup-bot").At(at).Has("nightly", "vms:read")
		page = page.Follow("Change").Press("Change it", "name", "night-bot", "description", "").At(at).Has("night-bot is changed.").Lacks("Asks for backups")
		page = page.Press("Switch it off").At(at).Has("night-bot is switched off.", "Its tokens do not work")
		page.Follow("New token").Has("night-bot is switched off").Lacks("Make it")
		page = page.Press("Switch it on").At(at).Has("night-bot is switched on.")
		page = page.Press("Take away of Tenant Viewer").At(at).Has("night-bot is not Tenant Viewer any more.", "It has no role yet")

		neighbor := s.As(portaltest.Neighbor)
		for _, below := range []string{"", "/change", "/roles", "/delete"} {
			neighbor.Open(at + below).Is(404).Lacks("night-bot")
		}
		neighbor.Post(at+"/off", "tenant", "beta").Is(404)
		neighbor.Post(at+"/delete", "tenant", "beta", "name", "night-bot").Is(404)
		neighbor.Post(at+"/roles", "tenant", "beta", "role_id", "role_tenant_admin").Is(404)
		b.Post(at+"/roles", "tenant", "acme", "role_id", "role_super_admin").Is(422).Has("Choose a role.")
		s.As(portaltest.Viewer).Post(at+"/delete", "tenant", "acme", "name", "night-bot").Is(403)
		s.As(portaltest.Viewer).Post(at+"/off", "tenant", "acme").Is(403)
		b.Open(keys + "/accounts/theirs").Is(404).Lacks("secret-bot")
		if s.Count(`SELECT count(*) FROM users WHERE service_account AND tenant_id = 'acme' AND name = 'night-bot' AND enabled`) != 1 {
			s.Error("somebody changed an account who may not")
		}

		page = b.Open(at).Follow("Delete the account").Has("Delete night-bot?", "Its 1 token stops working at once.")
		page.Press("Delete the account", "name", "night").Is(422)
		page.Press("Delete the account", "name", "night-bot").At(keys).Has("The service account night-bot is deleted.", "There is no service account yet", "There is no token yet")
		if s.Count(`SELECT count(*) FROM api_tokens`)+s.Count(`SELECT count(*) FROM users WHERE service_account AND tenant_id = 'acme'`) != 0 {
			s.Error("the account or its token is still there")
		}
	})
}

// TestSecretShowsOnce follows the secret of a token. It is in the answer to the form
// that made it, and nowhere else.
func TestSecretShowsOnce(t *testing.T) {
	s := portaltest.New(t)
	furnish(s)
	selfService(s, "acme")
	b := s.As(portaltest.Admin)
	form := regexp.MustCompile(`pxc_[A-Za-z0-9_-]{43}`)
	secretOf := func(p *portaltest.Page) string {
		t.Helper()
		p.Is(200).Has("It does not come again.")
		all := form.FindAllString(p.Text, -1)
		if len(all) == 0 || slices.ContainsFunc(all, func(one string) bool { return one != all[0] }) {
			t.Fatalf("the secrets are %q in %s", all, p)
		}
		if got := p.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("the page with a secret has Cache-Control %q", got)
		}
		if strings.Contains(strings.Join(p.Header.Values("Set-Cookie"), " "), all[0]) || strings.Contains(p.Address, all[0]) {
			t.Error("the secret is in a cookie or in the address")
		}
		return all[0]
	}
	works := func(secret string) int {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/vms", nil)
		r.Header.Set("Authorization", "Bearer "+secret)
		w := httptest.NewRecorder()
		s.Kit.Answer(w, r)
		return w.Code
	}

	made := b.Open(keys+"/tokens/new").Press("Make it", "name", "deploy", "read", "vms:read")
	first := secretOf(made)
	if got := works(first); got != 200 {
		t.Fatalf("the token does not work: %d", got)
	}
	one := made.Follow("I have kept it").Is(200)
	question := one.Follow("Give it a new secret").Is(200).Has("Give deploy a new secret?", "stops working at once")
	second := secretOf(question.Press("Give it a new secret"))
	if first == second || works(first) != 401 || works(second) != 200 {
		t.Errorf("after a new secret the old one gives %d and the new one %d", works(first), works(second))
	}
	for _, secret := range []string{first, second} {
		for _, path := range []string{keys, keys + "/tokens/new", one.Address, one.Address + "/renew", one.Address + "/delete", "/portal/activity/audit"} {
			b.Open(path).Is(200).Lacks(secret)
		}
		for _, column := range []string{"details::text", "coalesce(error_message, '')", "coalesce(resource_name, '')"} {
			if s.Count(`SELECT count(*) FROM audit_logs WHERE `+column+` LIKE '%`+secret+`%'`) != 0 {
				t.Errorf("the secret is in %s of the audit log", column)
			}
		}
		if s.Count(`SELECT count(*) FROM api_tokens WHERE token_hash LIKE '%`+secret+`%' OR token_prefix = '`+secret+`'`) != 0 {
			t.Error("the secret itself is in the database")
		}
	}
	if s.Count(`SELECT count(*) FROM audit_logs WHERE action IN ('apitoken.create', 'apitoken.rotate') AND user_id = 'admin' AND tenant_id = 'acme'`) != 2 {
		t.Error("the audit log does not say who made the secrets")
	}
	// A form that is refused shows none either.
	b.Post(one.Address+"/renew", "tenant", "beta").Is(409).Lacks("pxc_")
}
