package compliance

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// policies are the rules for passwords, sessions and the audit log. One row
// holds them, and it belongs to the provider: a change by another tenant
// changes nothing.
type policies struct {
	ID               string   `json:"id"`
	MinLength        int      `json:"password_min_length"`
	Uppercase        bool     `json:"password_require_uppercase"`
	Lowercase        bool     `json:"password_require_lowercase"`
	Numbers          bool     `json:"password_require_numbers"`
	Special          bool     `json:"password_require_special"`
	SessionMinutes   int      `json:"session_timeout_minutes"`
	SessionMax       int      `json:"session_max_concurrent"`
	LoginAttempts    int      `json:"login_max_failed_attempts"`
	LoginMinutes     int      `json:"login_lockout_duration_minutes"`
	LoginIPAttempts  int      `json:"login_ip_max_failed_attempts"`
	TrustedProxies   int      `json:"login_trusted_proxies"`
	AuditDays        int      `json:"audit_retention_days"`
	AuditCleanup     bool     `json:"audit_auto_cleanup"`
	SecondFactorRoot bool     `json:"require_2fa_for_super_admin"`
	Updated          web.Time `json:"updated_at"`
	UpdatedBy        *string  `json:"updated_by"`

	CacheMinutes     int `json:"compliance_cache_minutes" db:"-"`
	GuestConcurrency int `json:"compliance_guest_concurrency" db:"-"`
}

// The columns a client may change, all named as in the answer.
var (
	policyNumbers = []string{"password_min_length", "session_timeout_minutes", "session_max_concurrent", "login_max_failed_attempts", "login_lockout_duration_minutes",
		"login_ip_max_failed_attempts", "login_trusted_proxies", "audit_retention_days"}
	policySwitches = []string{"password_require_uppercase", "password_require_lowercase", "password_require_numbers", "password_require_special", "audit_auto_cleanup", "require_2fa_for_super_admin"}
)

// ShortestRetention is how many days an audit row stays at least.
const ShortestRetention = 30

var (
	errCollection = &api.Refusal{Status: http.StatusBadRequest, Body: object{"code": "E_COLLECTION_SETTINGS_INVALID",
		"error": "Invalid compliance collection settings: cache duration must be 0, 1, 5, 15 or 30 minutes, guests in parallel between 1 and 10."}}
	errRetention = &api.Refusal{Status: http.StatusBadRequest, Body: object{"code": "E_AUDIT_RETENTION_TOO_SHORT",
		"error": fmt.Sprintf("Audit retention must be a whole number of days, at least %d.", ShortestRetention)}}
	errOwnFactor = &api.Refusal{Status: http.StatusConflict, Body: object{"code": "E_NEED_OWN_2FA", "error": "Enable 2FA on your own account before enforcing this policy."}}
	errNoPolicy  = api.Refuse(http.StatusInternalServerError, "Security policies not initialized")
)

func readPolicies(c *api.Call, db querier) (policies, error) {
	rows, err := db.Query(c.Context(), `SELECT id, password_min_length, password_require_uppercase, password_require_lowercase, password_require_numbers, password_require_special,
			session_timeout_minutes, session_max_concurrent, login_max_failed_attempts, login_lockout_duration_minutes, login_ip_max_failed_attempts, login_trusted_proxies,
			audit_retention_days, audit_auto_cleanup, require_2fa_for_super_admin, updated_at, updated_by
		FROM security_policies WHERE id = 'default' AND tenant_id IN ($1, 'default')`, c.Caller.Tenant)
	if err != nil {
		return policies{}, fmt.Errorf("read the security policies: %w", err)
	}
	p, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[policies])
	if errors.Is(err, pgx.ErrNoRows) {
		return p, errNoPolicy
	}
	if err != nil {
		return p, fmt.Errorf("read the security policies: %w", err)
	}
	at, err := readCollection(c, db)
	p.CacheMinutes, p.GuestConcurrency = at.CacheMinutes, at.GuestConcurrency
	return p, err
}

func getPolicies(c *api.Call) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	p, err := readPolicies(c, c.DB)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, object{"data": p})
}

func putPolicies(c *api.Call) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	sent, err := settings.Body(c)
	if err != nil {
		return err
	}
	var form loose.Object
	switch v := sent.(type) {
	case object:
		form = v
	case []any: // has none of the fields
	default:
		return errBody
	}
	if err := checkCollection(form); err != nil {
		return err
	}
	if days, isNumber := form["audit_retention_days"].(float64); form.Has("audit_retention_days") && (!isNumber || days != math.Trunc(days) || days < ShortestRetention) {
		return errRetention
	}
	var saved policies
	err = c.Tx(func(tx pgx.Tx) error {
		if form["require_2fa_for_super_admin"] == true {
			if err := ownFactor(c, tx); err != nil {
				return err
			}
		}
		if err := storePolicies(c, tx, form); err != nil {
			return err
		}
		if err := storeCollection(c, tx, form); err != nil {
			return err
		}
		if saved, err = readPolicies(c, tx); err != nil {
			return err
		}
		c.Audit.ForgetProxies() // the row shows the address as the new policies see it
		_, err := c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: "update", Category: "security", ResourceType: "security_policies", ResourceID: "default", ResourceName: "Security Policies", Details: form})
		return err
	})
	c.Audit.ForgetProxies()
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, object{"data": saved})
}

// ownFactor refuses to require a second factor of the super admins when the
// caller has none: that would lock them out.
func ownFactor(c *api.Call, tx pgx.Tx) error {
	var on, own bool
	err := tx.QueryRow(c.Context(), `SELECT require_2fa_for_super_admin, coalesce((SELECT totp_enabled FROM users WHERE id = $2), false)
		FROM security_policies WHERE id = 'default' AND tenant_id = $1 FOR UPDATE`, c.Caller.Tenant, c.Caller.UserID).Scan(&on, &own)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the second factor: %w", err)
	}
	if !on && !own {
		return errOwnFactor
	}
	return nil
}

// storePolicies stores the known fields. A negative number and a value that is
// neither a number nor a switch are left out, as in Node.
func storePolicies(c *api.Call, tx pgx.Tx, form loose.Object) error {
	var set []string
	args := []any{c.Caller.Tenant, time.Now().UTC().Truncate(time.Millisecond), c.Caller.UserID}
	add := func(column string, value any) {
		args = append(args, value)
		set = append(set, fmt.Sprintf("%s = $%d", column, len(args)))
	}
	for _, column := range policyNumbers {
		switch v := form[column].(type) {
		case bool:
			return wrongType(column)
		case float64:
			if v > math.MaxInt32 {
				return wrongType(column)
			}
			if v >= 0 {
				add(column, int(v))
			}
		}
	}
	for _, column := range policySwitches {
		switch v := form[column].(type) {
		case float64:
			if v >= 0 {
				return wrongType(column)
			}
		case bool:
			add(column, v)
		}
	}
	if len(set) == 0 {
		return nil
	}
	if _, err := tx.Exec(c.Context(), `UPDATE security_policies SET updated_at = $2, updated_by = $3, `+strings.Join(set, ", ")+` WHERE id = 'default' AND tenant_id = $1`, args...); err != nil {
		return fmt.Errorf("store the security policies: %w", err)
	}
	return nil
}

// collection says how the hardening checks read a connection: how long an
// answer is kept, and how many guests are read at once.
type collection struct {
	CacheMinutes     int `json:"cacheMinutes"`
	GuestConcurrency int `json:"guestConcurrency"`
}

const collectionSetting = "compliance.collection"

func cacheMinutes(v any) (int, bool) {
	n, ok := v.(float64)
	return int(n), ok && slices.Contains([]float64{0, 1, 5, 15, 30}, n)
}

func guestsAtOnce(v any) (int, bool) {
	n, ok := v.(float64)
	return int(n), ok && n == math.Trunc(n) && n >= 1 && n <= 10
}

func readCollection(c *api.Call, db querier) (collection, error) {
	raw, _, err := settings.Get(c.Context(), db, collectionSetting, c.Caller.Tenant)
	stored, _ := raw.(object)
	at := collection{5, 4}
	if n, ok := cacheMinutes(stored["cacheMinutes"]); ok {
		at.CacheMinutes = n
	}
	if n, ok := guestsAtOnce(stored["guestConcurrency"]); ok {
		at.GuestConcurrency = n
	}
	return at, err
}

const (
	cacheField  = "compliance_cache_minutes"
	guestsField = "compliance_guest_concurrency"
)

func checkCollection(form loose.Object) error {
	_, cache := cacheMinutes(form[cacheField])
	_, guests := guestsAtOnce(form[guestsField])
	if form.Has(cacheField) && !cache || form.Has(guestsField) && !guests {
		return errCollection
	}
	return nil
}

func storeCollection(c *api.Call, tx pgx.Tx, form loose.Object) error {
	if !form.Has(cacheField) && !form.Has(guestsField) {
		return nil
	}
	if err := settings.Lock(c.Context(), tx, collectionSetting, c.Caller.Tenant); err != nil {
		return err
	}
	at, err := readCollection(c, tx)
	if err != nil {
		return err
	}
	if n, ok := cacheMinutes(form[cacheField]); ok {
		at.CacheMinutes = n
	}
	if n, ok := guestsAtOnce(form[guestsField]); ok {
		at.GuestConcurrency = n
	}
	return settings.Set(c.Context(), tx, collectionSetting, c.Caller.Tenant, at)
}
