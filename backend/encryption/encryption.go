// Package encryption has the settings pages about keys: the data keys that
// seal the stored secrets, and the certificates of the HTTPS listener. All of
// it is for a super admin of the provider.
package encryption

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/keyring"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes. The license check for an external key service is
// left out.
func Register(k *api.Kit) {
	const base = "/api/v1/settings/encryption"
	of := func(action string) *audit.Route {
		return &audit.Route{Category: "security", Action: action, ResourceType: "encryption_key"}
	}
	setKEK := of("encryption.set_kek")
	setKEK.OmitRequestBody = true // it has the login of a key service
	k.Path(base, map[string]api.Route{"GET": {Do: status}})
	k.Path(base+"/rotate", map[string]api.Route{"POST": {Do: rotate, Audit: of("encryption.rotate_dek")}})
	k.Path(base+"/recovery-key", map[string]api.Route{"POST": {Do: createRecoveryKey, Audit: of("encryption.recovery_key")}})
	k.Path(base+"/kek", map[string]api.Route{"PUT": {Do: setKey, Audit: setKEK}})
	r := &recovery{}
	k.Path(base+"/recover", map[string]api.Route{"POST": {
		Do: r.recover, Audit: of("encryption.recovery_key"), NoKeys: true,
		Public: "Signing in can need the lost keys. It checks the session itself, and without one takes the recovery key only while the keys are lost.",
	}})
	k.Path("/api/v1/settings/tls/certificates", map[string]api.Route{"GET": {Do: certificates}})
}

// mayManage refuses everyone but a super admin working in the provider's
// tenant.
func mayManage(c *api.Call) error {
	forbidden := api.Refuse(http.StatusForbidden, "Forbidden")
	if c.Caller.Tenant != authz.DefaultTenant {
		return forbidden
	}
	if err := c.CanGlobally("admin.settings"); err != nil {
		return err
	}
	super, err := rbac.Super(c)
	if err != nil {
		return err
	}
	if !super {
		return forbidden
	}
	return nil
}

func status(c *api.Call) error {
	if err := mayManage(c); err != nil {
		return err
	}
	s, err := c.Keys.Status(c.Context())
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": s})
}

// record writes the audit row of a change to the keys. Such a row has names of
// keys and never a key.
func record(ctx context.Context, c *api.Call, tx pgx.Tx, action, kid string, details map[string]any) error {
	_, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: action, Category: "security", ResourceType: "encryption_key", ResourceID: kid, Details: details})
	return err
}

func rotate(c *api.Call) error {
	if err := mayManage(c); err != nil {
		return err
	}
	kid, err := c.Keys.Rotate(c.Context(), c.Caller.UserID, func(ctx context.Context, tx pgx.Tx, kid string) error {
		return record(ctx, c, tx, "encryption.rotate_dek", kid, map[string]any{"kid": kid})
	})
	if errors.Is(err, keyring.ErrRotating) {
		return api.Refuse(http.StatusConflict, "rotation_in_progress")
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusAccepted, map[string]any{"data": map[string]string{"kid": kid}})
}

// readBody reads a JSON object, or nil when the body is anything else.
func readBody(c *api.Call) map[string]any {
	var raw json.RawMessage
	var body map[string]any
	if c.Decode(&raw) != nil || json.Unmarshal(raw, &body) != nil {
		return nil
	}
	return body
}

func createRecoveryKey(c *api.Call) error {
	if err := mayManage(c); err != nil {
		return err
	}
	replace := readBody(c)["replace"] == true
	key, err := c.Keys.CreateRecoveryKey(c.Context(), c.Caller.UserID, replace, func(ctx context.Context, tx pgx.Tx) error {
		what := "created"
		if replace {
			what = "replaced"
		}
		return record(ctx, c, tx, "encryption.recovery_key", "", map[string]any{what: true})
	})
	if errors.Is(err, keyring.ErrRecoveryKeyExists) {
		return api.Refuse(http.StatusConflict, "recovery_key_exists")
	}
	if err != nil {
		return err
	}
	c.W.Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusCreated, map[string]any{"data": map[string]string{"recoveryKey": key}})
}

func setKey(c *api.Call) error {
	if err := mayManage(c); err != nil {
		return err
	}
	body := readBody(c)
	kind, _ := body["kind"].(string)
	input, isObject := body["settings"].(map[string]any)
	if _, sent := body["settings"]; !keyring.KnownKind(kind) || sent && !isObject {
		return api.Refuse(http.StatusBadRequest, "invalid_settings")
	}
	change, err := c.Keys.SetKEK(c.Context(), kind, input, c.Caller.UserID, func(ctx context.Context, tx pgx.Tx, change keyring.Change) error {
		return record(ctx, c, tx, "encryption.set_kek", "", map[string]any{"from": change.From, "to": change.To, "source": change.Source})
	})
	explain := func(code, detail string) error {
		return &api.Refusal{Status: http.StatusBadRequest, Body: struct {
			Error  string `json:"error"`
			Detail string `json:"detail"`
		}{code, detail}}
	}
	var settings *keyring.SettingsError
	var test *keyring.TestError
	switch {
	case errors.As(err, &settings):
		return explain("invalid_settings", settings.Error())
	case errors.As(err, &test):
		return explain("kek_test_failed", test.Error())
	case errors.Is(err, keyring.ErrNoRecoveryKey):
		return api.Refuse(http.StatusConflict, "recovery_key_required")
	case errors.Is(err, keyring.ErrChanging):
		return api.Refuse(http.StatusConflict, "kek_change_in_progress")
	case err != nil:
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": struct {
		Ref     string `json:"ref"`
		Changed bool   `json:"changed"`
	}{change.To, change.To != change.From}})
}

type recovery struct{ tries tries }

// recover brings the keys back with the recovery key. While the keys are lost
// it needs no session, because signing in can itself need a sealed secret. The
// recovery key, 96 random bytes, is the credential then. It only moves the keys
// under the key-encrypting key that the install is configured for.
func (r *recovery) recover(c *api.Call) error {
	u, err := c.Sessions.User(c.R)
	if err == nil {
		audit.SetActor(c.Context(), audit.Actor{UserID: u.ID, Email: u.Email, Tenant: u.Tenant})
		c.Caller = principal.Principal{Kind: principal.Session, Tenant: u.Tenant, UserID: u.ID, Email: u.Email, SessionID: u.Session, Connections: principal.Connections{All: true}}
		err = mayManage(c)
	}
	address := ""
	if err != nil {
		if c.Keys.Err() == nil {
			return err
		}
		c.Caller = principal.Principal{} // the audit log still names who it was
		if address = c.Audit.ClientIP(c.R); address == "" {
			address = "unknown"
		}
		if !r.tries.allow(address) {
			c.W.Header().Set("Retry-After", "60")
			return api.Refuse(http.StatusTooManyRequests, "too_many_attempts")
		}
	}
	wrong := api.Refuse(http.StatusBadRequest, "invalid_recovery_key")
	key, _ := readBody(c)["recoveryKey"].(string)
	if strings.TrimSpace(key) == "" {
		return wrong
	}
	result, err := c.Keys.Recover(c.Context(), key, c.Caller.UserID, func(ctx context.Context, tx pgx.Tx, done keyring.Recovery) error {
		details := map[string]any{"recovered": done.Moved, "to": done.To}
		if done.Lost != "" {
			details["kekReset"] = done.Lost
		}
		if address != "" {
			details["ip"] = address
		}
		return record(ctx, c, tx, "encryption.recovery_key", "", details)
	})
	if errors.Is(err, keyring.ErrBadRecoveryKey) {
		return wrong
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": struct {
		Moved     int  `json:"moved"`
		Available bool `json:"available"`
		// Go does not run with the redirect to a shared address yet.
		OpensOnVIP bool `json:"opensOnVip"`
		Reset      bool `json:"kekReset"`
	}{result.Moved, c.Keys.Err() == nil, false, result.Lost != ""}})
}

// certificate is a certificate of the HTTPS listener, without its private key.
type certificate struct {
	ID          string   `json:"id"`
	Source      string   `json:"source"`
	Name        string   `json:"commonName"`
	Names       []string `json:"sanNames"`
	Issuer      string   `json:"issuer"`
	Serial      string   `json:"serial"`
	Fingerprint string   `json:"fingerprint"`
	From        web.Time `json:"notBefore"`
	Until       web.Time `json:"notAfter"`
	Active      bool     `json:"isActive"`
	Created     web.Time `json:"createdAt"`
}

// certificates lists the newest certificates. Node changes them, because the
// listener is in its process.
func certificates(c *api.Call) error {
	if err := mayManage(c); err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT id, source, common_name, coalesce(san_names, '{}'), issuer, serial, fingerprint, not_before, not_after, is_active, created_at
		FROM tls_certificates ORDER BY created_at DESC LIMIT 20`)
	if err != nil {
		return fmt.Errorf("list the certificates: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[certificate])
	if err != nil {
		return fmt.Errorf("list the certificates: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"certificates": found})
}
