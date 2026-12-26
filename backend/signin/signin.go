// Package signin signs users in and out and looks after their account: the
// addresses NextAuth 4 answers under /api/auth, the second factor, single
// sign-on, first-run setup, and the settings of all of these. Ported from
// legacy/frontend/src/lib/auth and next-auth 4.24.15.
//
// Go and Node accept each other's cookies, because Node serves the pages.
//
// Intended differences from Node:
//
//   - A user without a role is never made a super admin.
//   - First-run setup always needs the setup token. Without one in the
//     settings, the server makes one and writes it to its log.
//   - A lookup that fails refuses. Node lets a session go on when it cannot
//     check it, and counts no failed sign-ins when it cannot read the policy.
//   - Ending sessions or removing the second factor marks the user's access to
//     Kubernetes clusters. Node's sweeper takes it out of the cluster.
//   - The server asks an LDAP directory itself. Node left that to the closed
//     orchestrator. docs/ldap.md has the design.
package signin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/session"
)

const (
	notSignedIn  = "Not authenticated"
	unauthorized = "Unauthorized"
)

// Register adds the routes.
func Register(k *api.Kit) {
	own := func(category, kind string) *audit.Route { return &audit.Route{Category: category, ResourceType: kind} }

	k.Path("/api/v1/auth/2fa/status", map[string]api.Route{"GET": {Do: factorStatus, Own: unauthorized}})
	k.Path("/api/v1/auth/2fa/enroll/start", map[string]api.Route{"POST": {
		Do: startEnrollment, Own: unauthorized, Enrolling: true, NoAudit: "starts an enrollment; nothing changes until enroll/verify, which is audited",
	}})
	k.Path("/api/v1/auth/2fa/enroll/verify", map[string]api.Route{"POST": {Do: finishEnrollment, Own: unauthorized, Enrolling: true, Audit: own("auth", "verify")}})
	k.Path("/api/v1/auth/2fa/recovery-codes/regenerate", map[string]api.Route{"POST": {Do: replaceRecoveryCodes, Own: unauthorized, Audit: own("auth", "regenerate")}})
	k.Path("/api/v1/auth/2fa/disable", map[string]api.Route{"POST": {Do: disableFactor, Own: unauthorized, Audit: own("auth", "disable")}})

	k.Path("/api/v1/auth/sessions", map[string]api.Route{
		"GET":    {Do: listSessions, Own: unauthorized},
		"DELETE": {Do: endOtherSessions, Own: unauthorized, Audit: own("auth", "session")},
	})
	k.Path("/api/v1/auth/sessions/{sid}", map[string]api.Route{
		"DELETE": {Do: endSession, Own: unauthorized, Audit: &audit.Route{Category: "auth", ResourceType: "session", ResourceParam: "sid"}},
	})
	k.Path("/api/v1/auth/password", map[string]api.Route{"POST": {
		// The new password is under a key that names no secret, so no body in the row.
		Do: changePassword, Own: unauthorized, Audit: &audit.Route{Category: "auth", Action: "password_changed", ResourceType: "user", OmitRequestBody: true},
	}})
	k.Path("/api/v1/auth/me/tenants", map[string]api.Route{"GET": {Do: myTenants, Own: notSignedIn, Enrolling: true}})
	k.Path("/api/v1/auth/switch-tenant", map[string]api.Route{"POST": {Do: switchTenant, Own: notSignedIn, Audit: own("auth", "switch_tenant")}})

	identity := &providers{kit: k, getenv: k.Getenv}
	k.Path("/api/v1/auth/oidc/logout-url", map[string]api.Route{"GET": {
		Do: identity.signOutAddress, Public: "the page asks while it signs out, when the session may be over; it checks the cookie itself",
	}})
	k.Path("/api/v1/auth/providers", map[string]api.Route{"GET": {Do: signInOptions, Public: "the sign-in page asks how a user may sign in"}})

	k.Path("/api/v1/auth/oidc", map[string]api.Route{
		"GET": {Do: readSSO},
		"PUT": {Do: saveSSO, Audit: own("settings", "oidc")},
	})
	k.Path("/api/v1/auth/oidc/test", map[string]api.Route{"POST": {Do: identity.testSSO, NoAudit: "a test of the discovery, which writes its own rows"}})
	k.Path("/api/v1/auth/oidc/connections", map[string]api.Route{"GET": {Do: listTenantSSO}})
	k.Path("/api/v1/auth/oidc/connections/{tenantId}", map[string]api.Route{
		"GET":    {Do: readTenantSSO, Token: "tenant-oidc-connection-get"},
		"PUT":    {Do: identity.saveTenantSSO, Token: "tenant-oidc-connection-update", Audit: own("settings", "oidc")},
		"DELETE": {Do: deleteTenantSSO, Token: "tenant-oidc-connection-delete", Audit: own("settings", "oidc")},
	})
	k.Path("/api/v1/auth/ldap", map[string]api.Route{
		"GET": {Do: readLDAP},
		"PUT": {Do: saveLDAP, Audit: own("settings", "ldap")},
	})
	k.Path("/api/v1/auth/ldap/test", map[string]api.Route{"POST": {Do: tryLDAP, NoAudit: "it writes its own row"}})

	first := newSetup(k)
	k.Path("/api/v1/auth/setup", map[string]api.Route{
		"GET":  {Do: first.needed, Public: "asked before the first user exists"},
		"POST": {Do: first.run, Public: "makes the first user, with the setup token", Audit: own("auth", "setup")},
	})

	// These answer without the stored keys: an administrator signs in to recover
	// them. What needs a secret, such as a second factor, fails until then.
	nextAuth := map[string]api.Route{
		"GET": {Do: identity.nextAuth, Public: "anyone may sign in", NoKeys: true},
		"POST": {
			Do: identity.nextAuth, Public: "anyone may sign in", NoKeys: true, NoAudit: "writes its own rows for a sign-in, a failure and a sign-out",
			OtherSites: "an identity provider may send its answer as a form; the other actions check the form token",
		},
	}
	k.Path("/api/auth/{action}", nextAuth)
	k.Path("/api/auth/{action}/{provider}", nextAuth)

	const health = "asked by whatever watches the server"
	k.Path("/api/health", map[string]api.Route{"GET": {Do: healthy, Public: health, NoKeys: true}})
	k.Path("/api/health/live", map[string]api.Route{"GET": {Do: alive, Public: health, NoKeys: true}})
}

// record writes a row of the audit log. On a public route the actor is whoever
// the browser is still signed in as, as in Node.
func record(c *api.Call, e audit.Entry) error {
	if c.Caller.Kind != principal.Token && c.Caller.UserID == "" {
		var actor audit.Actor
		if u, err := c.Sessions.Find(c.R, session.Rules{Own: true, Enrolling: true}); err == nil {
			actor = audit.Actor{UserID: u.ID, Email: u.Email, Tenant: u.Tenant}
		}
		audit.SetActor(c.Context(), actor)
	}
	_, err := c.Audit.Record(c.Context(), e)
	return err
}

// object reads a JSON body. A value that is not an object has no fields.
func object(c *api.Call) (map[string]any, error) {
	var body any
	if err := c.Decode(&body); err != nil {
		return nil, err
	}
	if body == nil {
		return nil, api.Refuse(http.StatusInternalServerError, "The request body is not a JSON object")
	}
	fields, _ := body.(map[string]any)
	return fields, nil
}

// truthy is how JavaScript reads a value as yes or no.
func truthy(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case json.Number:
		f, err := v.Float64()
		return err != nil || f != 0
	}
	return true
}

// words is a value as JavaScript turns it into text.
func words(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	case bool:
		return fmt.Sprint(v)
	case json.Number:
		return v.String()
	case []any:
		parts := make([]string, len(v))
		for i := range v {
			parts[i] = words(v[i])
		}
		return strings.Join(parts, ",")
	}
	return "[object Object]"
}

// trimmed is a value when it is text, without the space around it.
func trimmed(v any) string {
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

// lowered is a text in small letters as JavaScript has them. Go would turn the
// Turkish capital I with a dot into a plain i, and so one address into another.
func lowered(s string) string {
	return strings.ToLower(strings.ReplaceAll(s, "\u0130", "i\u0307"))
}

// escape is encodeURIComponent.
func escape(s string) string {
	return strings.NewReplacer("+", "%20", "%21", "!", "%27", "'", "%28", "(", "%29", ")", "%2A", "*").Replace(url.QueryEscape(s))
}

// origin is the public address of the server, without a path.
func publicOrigin(c *api.Call) string {
	if set := c.Getenv("NEXTAUTH_URL"); set != "" {
		return strings.TrimRight(set, "/")
	}
	return requestOrigin(c.R)
}

// PublicAddress is where people find the server, such as https://host, or ""
// when NEXTAUTH_URL does not say it. It never comes from a request, so it is
// right for a letter: a request can name any host.
func PublicAddress(k *api.Kit) string {
	u, ok := parseHTTP(k.Getenv("NEXTAUTH_URL"))
	if !ok {
		return ""
	}
	return shownAddress(u)
}

func requestOrigin(r *http.Request) string {
	scheme := "http"
	if first, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ","); strings.EqualFold(strings.TrimSpace(first), "https") || r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

const superAdmin = `EXISTS (SELECT 1 FROM rbac_user_roles a WHERE a.user_id = $1 AND a.role_id = 'role_super_admin' AND (a.expires_at IS NULL OR a.expires_at > $2))`

// mustEnroll reports whether a user has to have a second factor.
func mustEnroll(ctx context.Context, c *api.Call, user string) (yes bool, err error) {
	err = c.DB.QueryRow(ctx, `SELECT u.require_2fa_enrollment OR `+superAdmin+` AND
			coalesce((SELECT require_2fa_for_super_admin FROM security_policies WHERE id = 'default'), false)
		FROM users u WHERE u.id = $1`, user, now()).Scan(&yes)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return yes, err
}

// closeClusters takes back what a user can do in Kubernetes clusters without a
// session: tokens of the relay end now, and the sweeper removes personal
// access from each cluster.
func closeClusters(ctx context.Context, tx pgx.Tx, user, reason string) error {
	at := now()
	if _, err := tx.Exec(ctx, `UPDATE k8s_relay_tokens SET revoked_at = $2, revoked_reason = $3, revoked_by = NULL
		WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2`, user, at, reason); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE k8s_user_accesses SET state = 'revoke_pending', updated_at = $2 WHERE user_id = $1 AND state <> 'revoke_pending'`, user, at)
	return err
}

// EndSessions signs a user out everywhere but in the session keep, if there is
// one, and takes back their access to clusters. It returns how many sessions
// that ended.
func EndSessions(ctx context.Context, tx pgx.Tx, user, keep, reason string) (int64, error) {
	tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = $3 WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL`, user, keep, now())
	if err != nil {
		return 0, fmt.Errorf("end the sessions of a user: %w", err)
	}
	return tag.RowsAffected(), closeClusters(ctx, tx, user, reason)
}

func healthy(c *api.Call) error {
	if c.R.URL.Query().Get("live") == "1" {
		return alive(c)
	}
	ctx, cancel := context.WithTimeout(c.Context(), 10*time.Second)
	defer cancel()
	answer := map[string]any{"status": "healthy", "db": "reachable", "timestamp": time.Now().UTC().Format(jsTime)}
	status := http.StatusOK
	if _, err := c.DB.Exec(ctx, `SELECT 1`); err != nil {
		answer["status"], answer["db"], status = "unhealthy", "unreachable", http.StatusServiceUnavailable
	}
	return c.JSON(status, answer)
}

func alive(c *api.Call) error {
	return c.JSON(http.StatusOK, map[string]any{"status": "alive", "timestamp": time.Now().UTC().Format(jsTime)})
}
