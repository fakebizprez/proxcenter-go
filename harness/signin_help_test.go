package harness

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	kdf "golang.org/x/crypto/argon2"

	"github.com/fakebizprez/proxcenter-go/backend/session"
)

// passwordHash is the hash of the password every user of a scenario has.
var passwordHash = sync.OnceValue(func() string { return hashWith(2) })

func hashWith(passes uint32) string {
	salt := []byte("harness-salt-16b")
	b64 := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=19$m=19456,t=%d,p=1$%s$%s", passes, b64(salt), b64(kdf.IDKey([]byte(password), salt, passes, 19456, 1, 32)))
}

// person is a user of a scenario. Their id is also the name of the actor, and
// their address is <id>@example.test.
type siPerson struct {
	id     string
	tenant string // default when empty, and "-" for none
	role   string // none when empty
	on     string // a connection the role is limited to
	set    string // more columns: "totp_enabled = true"
}

func execute(t testing.TB, s *Side, query string, args ...any) {
	t.Helper()
	if _, err := s.DB.Exec(t.Context(), query, args...); err != nil {
		t.Errorf("%s: %v", query, err)
	}
}

const utc = `now() AT TIME ZONE 'UTC'`

func addPeople(t testing.TB, s *Side, siPeople ...siPerson) {
	t.Helper()
	for i, p := range siPeople {
		execute(t, s, `INSERT INTO users (id, email, password, name, role, auth_provider, enabled, created_at, updated_at) VALUES ($1, $2, $3, $4, 'viewer', 'credentials', true, `+utc+`, `+utc+`)`,
			p.id, p.id+"@example.test", passwordHash(), "The "+p.id)
		tenant := p.tenant
		if tenant == "" {
			tenant = "default"
		}
		if tenant != "-" {
			execute(t, s, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, $2, true, `+utc+` + $3 * interval '1 second')`, p.id, tenant, i)
		} else {
			tenant = "default"
		}
		if p.role != "" {
			kind, target := "global", any(nil)
			if p.on != "" {
				kind, target = "connection", p.on
			}
			execute(t, s, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ($1, $2, $3, $4, $5, $6, `+utc+`)`,
				"grant-"+p.id, p.id, p.role, kind, target, tenant)
		}
		if p.set != "" {
			execute(t, s, `UPDATE users SET `+p.set+` WHERE id = $1`, p.id)
		}
	}
}

func addTenant(t testing.TB, s *Side, id, model string) {
	t.Helper()
	execute(t, s, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ($1, $1 || '-slug', 'Tenant ' || $1, $2, `+utc+`, `+utc+`)`, id, model)
}

// open signs people in without the server: a row, and a cookie made by the Go
// code. A recording of Node with it proves that Node takes Go's cookies.
func open(t testing.TB, s *Side, change func(claims map[string]any), ids ...string) {
	t.Helper()
	sessions, err := session.New(s.DB, nil, session.Config{Secret: sessionSecret, PublicURL: s.URL})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		execute(t, s, `INSERT INTO sessions (id, user_id, created_at, last_seen_at, ip_address, user_agent) VALUES ($1, $2, `+utc+`, `+utc+`, '192.0.2.7', 'Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0')`, "session-"+id, id)
		claims := map[string]any{"id": id, "sub": id, "email": id + "@example.test", "name": "The " + id, "role": "viewer", "authProvider": "credentials",
			"tenantId": "default", "mustEnroll2fa": false, "sid": "session-" + id, "authAt": time.Now().UnixMilli()}
		if change != nil {
			change(claims)
		}
		s.setCookie(t, id, sessions, claims)
	}
}

func (s *Side) setCookie(t testing.TB, actor string, sessions *session.Sessions, claims map[string]any) {
	t.Helper()
	token, err := sessions.Seal("", claims, sessions.Absolute())
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(s.URL)
	s.client(actor).Jar.SetCookies(u, []*http.Cookie{{Name: sessions.CookieName(), Value: token, Path: "/"}})
}

// before joins what a step needs first.
func siBefore(steps ...func(testing.TB, *Side)) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		for _, f := range steps {
			f(t, s)
		}
	}
}

// totpCode is the code an authenticator shows, some steps from now.
func totpCode(secret string, steps int64) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		panic(err)
	}
	mac := hmac.New(sha1.New, key)
	_ = binary.Write(mac, binary.BigEndian, time.Now().Unix()/30+steps)
	sum := mac.Sum(nil)
	at := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[at:])&0x7fffffff)%1_000_000)
}

// showCode sets {{code}} to what the authenticator shows, and hides the number
// of the time step, which the database keeps.
func showCode(secret string, steps int64) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		// Not at the end of a step: the server would see the next one.
		for time.Now().Unix()%30 > 25 {
			time.Sleep(200 * time.Millisecond)
		}
		s.variables["code"] = totpCode(secret, steps)
		s.mask.hide(s.variables["code"], "<code>")
		for i := int64(-2); i <= 2; i++ {
			s.mask.numbers[fmt.Sprint(time.Now().Unix()/30+i)] = "<time step>"
		}
	}
}

func seal(t testing.TB, s *Side, text string) string {
	t.Helper()
	keys, err := s.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := keys.Encrypt(text)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func with(s Step, change func(*Step)) Step { change(&s); return s }

// saysLess explains why the text of an error differs.
const saysLess = "Node shows the text of its own database or JSON library, or nothing at all. Go says less, in the form every error has."

// crashed marks a step where Node's route throws, which gives an empty answer.
var crashed = map[string]string{"body": saysLess, "headers.Content-Type": saysLess}

// crashedAudited is the same for a route that leaves a row about it.
var crashedAudited = map[string]string{"body": saysLess, "headers.Content-Type": saysLess, "database.audit_logs.added.0.error_message": saysLess}

// enrollToken is what the first step of a second factor hands out.
func enrollToken(t testing.TB, s *Side, user, secret string, minutes int) string {
	t.Helper()
	part := func(v any) string { return base64.RawURLEncoding.EncodeToString([]byte(encode(v))) }
	now := time.Now()
	text := part(obj{"alg": "HS256"}) + "." + part(obj{"userId": user, "secretEnc": seal(t, s, secret), "iat": now.Unix(), "exp": now.Add(time.Duration(minutes) * time.Minute).Unix()})
	mac := hmac.New(sha256.New, []byte(sessionSecret))
	mac.Write([]byte(text))
	return text + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// connectSSO sets up the connection to the identity provider of a tenant. set
// changes columns of the row. The provider's own is "default".
func connectSSO(id, set string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		execute(t, s, `INSERT INTO oidc_config (id, tenant_id, enabled, provider_name, issuer_url, client_id, client_secret_enc, default_role, trusted_endpoints, created_at, updated_at)
			VALUES ($1, $1, true, 'SSO of ' || $1::text, $2, $3, $4, CASE $1::text WHEN 'default' THEN 'viewer' ELSE 'role_tenant_viewer' END, true, `+utc+`, `+utc+`) ON CONFLICT (id) DO NOTHING`,
			id, s.variables["idp"], IdPClient, seal(t, s, IdPSecret))
		if set != "" {
			execute(t, s, `UPDATE oidc_config SET `+set+` WHERE id = $1`, id)
		}
	}
}

// sso signs someone in through an identity provider: the start, which gives
// {{url}}, and the way back.
func sso(name, as, provider string, who Login, status int) []Step {
	return []Step{ssoStart(name, as, provider), ssoBack(name, as, provider, who, status)}
}

func ssoStart(name, as, provider string) Step {
	s := auth("to the identity provider: "+name, as, "/signin/"+provider, 200)
	s.Save = map[string]string{"url": "url"}
	return s
}

func ssoBack(name, as, provider string, who Login, status int) Step {
	return Step{Name: name, As: as, Method: "GET", Path: "/api/auth/callback/" + provider + "?code={{code}}&state={{state}}", Status: status, Before: func(t testing.TB, s *Side) {
		s.variables["code"], s.variables["state"] = s.idp(t).Authorize(t, s.variables["url"], who)
	}}
}

// says is a login of a user whose identity provider vouches for the address.
func says(sub, email string, more obj) Login {
	claims := obj{"sub": sub, "email": email, "email_verified": true, "name": "Name of " + sub}
	for k, v := range more {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	return Login{Claims: claims}
}

// addVDC gives a tenant a virtual datacenter.
func addVDC(id, tenant string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		// A trigger wants both rows at the end of the transaction.
		err := pgx.BeginFunc(t.Context(), s.DB, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), `INSERT INTO "Connection" (id, name, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('conn', 'Conn', 'https://127.0.0.1:4', '', now()) ON CONFLICT DO NOTHING`); err != nil {
				return err
			}
			_, err := tx.Exec(t.Context(), `INSERT INTO provider_connections (connection_id) VALUES ('conn') ON CONFLICT DO NOTHING`)
			return err
		})
		if err != nil {
			t.Error(err)
		}
		execute(t, s, `INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ($1, $2, 'conn', 'VDC ' || $1, $1, 'pool-' || $1)`, id, tenant)
	}
}

// addRole makes a role. audience may be empty.
func addRole(id, tenant, audience string, publishAll bool, publishedTo, permissions []string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		execute(t, s, `INSERT INTO rbac_roles (id, name, tenant_id, audience, publish_all, created_at, updated_at) VALUES ($1, 'Role ' || $1, nullif($2, ''), nullif($3, ''), $4, `+utc+`, `+utc+`)`, id, tenant, audience, publishAll)
		for _, to := range publishedTo {
			execute(t, s, `INSERT INTO rbac_role_publications (role_id, tenant_id) VALUES ($1, $2)`, id, to)
		}
		for _, p := range permissions {
			execute(t, s, `INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ($1, $2)`, id, p)
		}
	}
}

// addToken makes an API token of a user, whose secret becomes {{token <name>}}.
func addToken(name, tenant, user string, scopes ...string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		secret := "pxc_" + (name + "0000000000000000000000000000000000000000000")[:43]
		execute(t, s, `INSERT INTO api_tokens (id, tenant_id, name, token_prefix, token_hash, scopes, created_by_user_id, updated_at) VALUES ($1, $2, $1, $3, $4, $5::text::jsonb, $6, `+utc+`)`,
			name, tenant, secret[:12], tokenHash(secret), encode(scopes), user)
		s.variables["token "+name] = secret
	}
}

func tokenHash(secret string) string {
	mac := hmac.New(sha256.New, []byte(appSecret)) // see addKeys
	mac.Write([]byte(secret))
	return hex.EncodeToString(mac.Sum(nil))
}
