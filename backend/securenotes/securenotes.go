// Package securenotes has the route of the key that seals the secure notes of a
// tenant. Notes are encrypted and opened in the browser. The server never gets
// the passphrase: it keeps a hash that tells a browser whether a passphrase is
// right, and earlier keys sealed under the present one.
package securenotes

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const (
	use       = "vm.notes.secure"
	configure = "admin.settings"
)

// Register adds the routes.
func Register(k *api.Kit) {
	// The body holds the proof of the passphrase, which no row may show.
	row := &audit.Route{Category: "security", ResourceType: "secure_notes_key", OmitRequestBody: true}
	k.Path("/api/v1/secure-notes/key", map[string]api.Route{
		"GET":    {Do: show},
		"POST":   {Do: create, Audit: row},
		"PUT":    {Do: change, Audit: row},
		"DELETE": {Do: remove, Audit: row},
	})
}

// key is what a browser needs to check a passphrase.
type key struct {
	Salt       string `json:"salt"`
	Iterations int    `json:"iterations"`
	ProofHash  string `json:"proofHash"`
}

// earlier is a key used before, sealed under the present one.
type earlier struct {
	Fingerprint string `json:"fingerprint"`
	Wrapped     string `json:"wrappedKey"`
}

const (
	minIterations = 100_000
	maxIterations = 10_000_000
	maxEarlier    = 32
)

var (
	saltForm        = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	hashForm        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	proofForm       = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	fingerprintForm = regexp.MustCompile(`^[0-9a-f]{16}$`)
	wrappedForm     = regexp.MustCompile(`^[A-Za-z0-9_-]{80}$`)
)

func readKey(in loose.Object) (key, bool) {
	n, ok := loose.Integer(in["iterations"])
	k := key{in.String("salt"), n, in.String("proofHash")}
	return k, ok && n >= minIterations && n <= maxIterations && saltForm.MatchString(k.Salt) && hashForm.MatchString(k.ProofHash)
}

func readEarlier(v any) ([]earlier, bool) {
	list, ok := v.([]any)
	if !ok || len(list) > maxEarlier {
		return nil, false
	}
	out, seen := []earlier{}, map[string]bool{}
	for _, item := range list {
		in, _ := item.(map[string]any)
		e := earlier{loose.Object(in).String("fingerprint"), loose.Object(in).String("wrappedKey")}
		if !fingerprintForm.MatchString(e.Fingerprint) || seen[e.Fingerprint] || !wrappedForm.MatchString(e.Wrapped) {
			return nil, false
		}
		seen[e.Fingerprint] = true
		out = append(out, e)
	}
	return out, true
}

// readChange reads a new key with the proof of the one it replaces. That one
// must come first among the earlier keys, or its notes could not be opened any
// more.
func readChange(in loose.Object) (k key, replaces string, before []earlier, ok bool) {
	k, ok = readKey(in)
	proof := in.String("proofSecret")
	if !ok || !proofForm.MatchString(proof) {
		return k, "", nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(proof)
	if err != nil {
		return k, "", nil, false
	}
	sum := sha256.Sum256(raw)
	replaces = hex.EncodeToString(sum[:])
	before, ok = readEarlier(in["previousKeys"])
	return k, replaces, before, ok && k.ProofHash != replaces && len(before) > 0 && before[0].Fingerprint == replaces[:16]
}

func data(v any) any { return map[string]any{"data": v} }

func configured(yes bool) any { return data(map[string]any{"configured": yes}) }

var (
	invalid = api.Refuse(http.StatusBadRequest, "invalid_key")
	noKey   = api.Refuse(http.StatusNotFound, "no_key")
)

// show answers with the key of the tenant. Someone who may use secure notes on
// a single guest needs it as well.
func show(c *api.Call) error {
	if _, err := c.Scope(use); err != nil {
		return err
	}
	g, err := c.Grants()
	if err != nil {
		return err
	}
	canReset := g.CanGlobally(configure)
	var (
		k     key
		saved json.RawMessage
	)
	err = c.DB.QueryRow(c.Context(), `SELECT salt, iterations, proof_hash, previous_keys FROM secure_notes_keys WHERE tenant_id = $1`, c.Caller.Tenant).
		Scan(&k.Salt, &k.Iterations, &k.ProofHash, &saved)
	if errors.Is(err, pgx.ErrNoRows) {
		return c.JSON(http.StatusOK, data(map[string]any{"configured": false, "canReset": canReset}))
	}
	if err != nil {
		return fmt.Errorf("read the key of secure notes: %w", err)
	}
	var list any
	_ = json.Unmarshal(saved, &list)
	before, ok := readEarlier(list)
	if !ok {
		before = []earlier{}
	}
	return c.JSON(http.StatusOK, data(struct {
		Configured bool `json:"configured"`
		key
		Previous []earlier `json:"previousKeys"`
		CanReset bool      `json:"canReset"`
	}{true, k, before, canReset}))
}

func record(c *api.Call, action string, details map[string]any) error {
	_, err := c.Audit.Record(c.Context(), audit.Entry{Action: action, Category: "security", ResourceType: "secure_notes_key", ResourceID: c.Caller.Tenant, Details: details})
	return err
}

// create sets the first key of the tenant, and never replaces one. It binds
// everyone, so it takes the permission over the whole tenant.
func create(c *api.Call) error {
	if err := c.CanGlobally(use); err != nil {
		return err
	}
	in, _ := loose.Read(c.R.Body)
	k, ok := readKey(in)
	if !ok {
		return invalid
	}
	tag, err := c.DB.Exec(c.Context(), `INSERT INTO secure_notes_keys (tenant_id, salt, iterations, proof_hash, created_by) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`,
		c.Caller.Tenant, k.Salt, k.Iterations, k.ProofHash, c.Caller.UserID)
	if err != nil {
		return fmt.Errorf("store the key of secure notes: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return api.Refuse(http.StatusConflict, "key_exists")
	}
	if err := record(c, "create", map[string]any{"iterations": k.Iterations}); err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, configured(true))
}

// change replaces the key by someone who knows the present passphrase. Of two
// changes at once only one can prove it.
func change(c *api.Call) error {
	if err := c.CanGlobally(configure); err != nil {
		return err
	}
	in, _ := loose.Read(c.R.Body)
	k, replaces, before, ok := readChange(in)
	if !ok {
		return invalid
	}
	tag, err := c.DB.Exec(c.Context(), `UPDATE secure_notes_keys SET salt = $3, iterations = $4, proof_hash = $5, previous_keys = $6 WHERE tenant_id = $1 AND proof_hash = $2`,
		c.Caller.Tenant, replaces, k.Salt, k.Iterations, k.ProofHash, before)
	if err != nil {
		return fmt.Errorf("change the key of secure notes: %w", err)
	}
	if tag.RowsAffected() == 0 {
		var there bool
		if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT FROM secure_notes_keys WHERE tenant_id = $1)`, c.Caller.Tenant).Scan(&there); err != nil {
			return fmt.Errorf("read the key of secure notes: %w", err)
		}
		if !there {
			return noKey
		}
		return api.Refuse(http.StatusConflict, "key_changed")
	}
	if err := record(c, "update", map[string]any{"iterations": k.Iterations, "previousKeys": len(before)}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, configured(true))
}

// remove forgets the keys, when nobody knows the passphrase. Notes that are
// there still need it.
func remove(c *api.Call) error {
	if err := c.CanGlobally(configure); err != nil {
		return err
	}
	tag, err := c.DB.Exec(c.Context(), `DELETE FROM secure_notes_keys WHERE tenant_id = $1`, c.Caller.Tenant)
	if err != nil {
		return fmt.Errorf("remove the key of secure notes: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return noKey
	}
	if err := record(c, "delete", nil); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, configured(false))
}
