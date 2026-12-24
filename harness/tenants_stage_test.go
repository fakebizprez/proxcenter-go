package harness

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// The tenant scenarios share one stage. Besides admin, a super admin of the
// provider, it has users whose rights differ in one thing each:
//
//	nobody     provider, holds a permission no route here asks for
//	elsewhere  provider, holds every permission, but only on a connection that is not used
//	acme       holds every permission in the IaaS tenant "acme"
//	acme-else  the same as elsewhere, in acme
//	other      holds every permission in another IaaS tenant, "globex"
const (
	tnHidden   = "Node shows the text of its own database or JSON library. Go says less."
	tnRepeated = "The HTTP client of Go asks once more when a connection it kept open is closed. It repeats only reads."
	tnRule1    = "Node accepts a grant on any one object for a check that names none. See docs/security-fixes.md."
)

// tnSQL runs SQL with the scenario's variables filled in.
func tnSQL(statements ...string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		for _, q := range statements {
			if _, err := s.DB.Exec(t.Context(), s.fill(q)); err != nil {
				t.Errorf("%s: %v", q, err)
			}
		}
	}
}

func tnBoth(first, second func(testing.TB, *Side)) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) { first(t, s); second(t, s) }
}

var tnStageSQL = []string{
	`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES
		('acme', 'acme', 'Acme', 'iaas', now(), now()), ('globex', 'globex', 'Globex', 'iaas', now(), now())`,
	`INSERT INTO users (id, tenant_id, email, password, name, role, auth_provider, enabled, created_at, updated_at)
		SELECT v.id, v.tenant, v.id || '@example.test', a.password, v.id, 'viewer', 'credentials', true, now(), now()
		FROM users a, (VALUES ('nobody', 'default'), ('elsewhere', 'default'), ('acme', 'acme'), ('acme-else', 'acme'), ('other', 'globex')) v (id, tenant)
		WHERE a.email = 'admin@example.test'`,
	`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT id, tenant_id, true, now() FROM users WHERE email <> 'admin@example.test'`,
	`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r_all', 'Everything', true, now(), now()), ('r_little', 'Little', true, now(), now())`,
	`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_all', id FROM rbac_permissions`,
	`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_little', id FROM rbac_permissions WHERE name = 'events.view'`,
	`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES
		('g1', 'nobody', 'r_little', 'global', NULL, 'default', now()),
		('g2', 'elsewhere', 'r_all', 'connection', 'not-used', 'default', now()),
		('g3', 'acme', 'r_all', 'global', NULL, 'acme', now()),
		('g4', 'acme-else', 'r_all', 'connection', 'not-used', 'acme', now()),
		('g5', 'other', 'r_all', 'global', NULL, 'globex', now())`,
}

// tnStage signs in admin and the named users, and adds the connection {{conn}}.
func tnStage(users ...string) []Step {
	steps := []Step{{Name: "first administrator", Method: "POST", Path: "/api/v1/auth/setup", JSON: obj{"email": "admin@example.test", "password": password, "name": "Admin"}, Save: map[string]string{"admin id": "user.id"}, Status: 200}}
	admin := signIn("admin", "admin@example.test")
	admin[0].Before = tnSQL(tnStageSQL...)
	steps = append(steps, admin...)
	steps = append(steps, Step{Name: "add a connection", As: "admin", Method: "POST", Path: "/api/v1/connections", Status: 201, Save: map[string]string{"conn": "data.id"},
		JSON: obj{"name": "lab", "type": "pve", "baseUrl": "{{pve}}", "insecureTLS": true, "apiToken": PVEToken}})
	for _, u := range users {
		steps = append(steps, signIn(u, u+"@example.test")...)
	}
	return steps
}

// tnTokens makes API tokens of the provider, made by admin, whose scopes are
// given as "name: scope scope". One named "narrow" is limited to {{conn}}. The
// secrets are fixed, so that a recording can show their first characters. The
// scenario needs a license.
func tnTokens(tokens ...string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		for _, token := range tokens {
			name, scopes, _ := strings.Cut(token, ": ")
			secret := fmt.Sprintf("pxc_%-39s", name)
			secret = strings.ReplaceAll(secret, " ", "-")
			h := hmac.New(sha256.New, []byte(appSecret))
			h.Write([]byte(secret))
			_, err := s.DB.Exec(t.Context(), `INSERT INTO api_tokens (id, tenant_id, name, token_prefix, token_hash, scopes, connection_ids, created_by_user_id, created_by_email, created_at, updated_at)
				VALUES ($1, 'default', $1, $2, $3, to_jsonb($4::text[]), CASE WHEN $1 = 'narrow' THEN jsonb_build_array($5::text) END, $6, 'admin@example.test', now(), now())`,
				name, secret[:12], hex.EncodeToString(h.Sum(nil)), strings.Fields(scopes), s.variables["conn"], s.variables["admin id"])
			if err != nil {
				t.Error(err)
			}
			s.variables["token "+name] = secret
		}
	}
}

// tnWith sends a step with an API token instead of a session.
func (s Step) tnWith(token string) Step {
	s.As, s.Header = "", map[string]string{"Authorization": "Bearer {{token " + token + "}}"}
	return s
}

func (s Step) tnBefore(f func(testing.TB, *Side)) Step { s.Before = f; return s }

// tnBut marks intended differences, as pairs of place and reason.
func (s Step) tnBut(pairs ...string) Step {
	s.Intended = map[string]string{}
	for i := 0; i < len(pairs); i += 2 {
		s.Intended[pairs[i]] = pairs[i+1]
	}
	return s
}

func tnGet(name, as, path string, status int) Step {
	return Step{Name: name, As: as, Method: "GET", Path: path, Status: status}
}

func tnSend(name, as, method, path string, body any, status int) Step {
	return Step{Name: name, As: as, Method: method, Path: path, JSON: body, Status: status}
}

func tnRaw(name, as, method, path, body string, status int) Step {
	return Step{Name: name, As: as, Method: method, Path: path, Raw: body, Status: status}
}

func tnLost(name, as, path string) Step {
	return Step{Name: name, As: as, Method: "GET", Path: path, NoDatabase: true}
}

// tnAcmeVDC gives the tenant acme a vDC on the connection: both nodes, and the
// guests of the pool "apps".
var tnAcmeVDC = []string{
	`INSERT INTO provider_connections (connection_id) VALUES ('{{conn}}') ON CONFLICT DO NOTHING`,
	`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-acme', 'acme', '{{conn}}', 'Acme lab', 'acme-lab', 'apps')`,
	`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('vn1', 'v-acme', 'pve1'), ('vn2', 'v-acme', 'pve2')`,
	`INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ('vs1', 'v-acme', 'local-lvm')`,
	`INSERT INTO settings (key, tenant_id, value) VALUES ('vdc.usageHistory', 'default', '{"enabled": false}') ON CONFLICT DO NOTHING`, // or Node counts its use during any step
	tnHoldSampler,
}

// tnSecondConnection adds a connection with a fixed id, which is the same
// cluster. The harness cannot mask a random id inside the key of an object.
const tnSecondConnection = `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", country, latitude, longitude, "locationLabel", "updatedAt")
	SELECT 'c-two', 'second', type, "baseUrl", "insecureTLS", "apiTokenEnc", 'FR', 1, 2, 'Lab', now() FROM "Connection" WHERE id = '{{conn}}' RETURNING id)
	INSERT INTO provider_connections (connection_id) SELECT id FROM c`

func (s Step) tnSave(name, path string) Step { s.Save = map[string]string{name: path}; return s }

// tnNetworkName is the name Proxmox gets for a network, made from a text.
func tnNetworkName(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "v" + hex.EncodeToString(sum[:])[:7]
}
