package keyring

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/secret"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// liveFor is how long a process counts as alive after its last beat.
const liveFor = 2 * time.Minute

var (
	// ErrRotating means that a rotation has not finished: a new key waits, or
	// the previous one still has values under it.
	ErrRotating = errors.New("a rotation of the data key is still under way")
	// ErrChanging means that keys are still moving to another key-encrypting key.
	ErrChanging = errors.New("a change of the key-encrypting key is still under way")
	// ErrNoRecoveryKey refuses a key service without a recovery key: losing
	// access to the service would lose every secret.
	ErrNoRecoveryKey = errors.New("a recovery key is needed first")
)

// SettingsError names a setting that was refused, never its value.
type SettingsError struct{ message string }

func (e *SettingsError) Error() string { return e.message }

// TestError says why a new key-encrypting key did not give a test key back. It
// has the kind of provider and the HTTP status, never a secret.
type TestError struct{ cause error }

func (e *TestError) Error() string { return e.cause.Error() }

// providers returns the key-encrypting keys as the settings have them now. The
// lock is not held afterwards, because a key service can take seconds.
func (k *Keys) providers(ctx context.Context) (p *providers, sealed string, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.loadProviders(ctx); err != nil {
		return nil, "", err
	}
	return k.kek, k.sealed, nil
}

// Rotate makes a data key that waits until every process holds it, and returns its
// id. Here and below, audit writes the audit row in the same transaction.
func (k *Keys) Rotate(ctx context.Context, by string, audit func(context.Context, pgx.Tx, string) error) (string, error) {
	rotating := func(q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) error {
		var is bool
		err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM encryption_keys WHERE purpose = 'dek' AND state IN ('pending', 'retiring'))`).Scan(&is)
		if err == nil && is {
			err = ErrRotating
		}
		return err
	}
	if err := rotating(k.db); err != nil {
		return "", fmt.Errorf("rotate the data key: %w", err)
	}
	p, _, err := k.providers(ctx)
	if err != nil {
		return "", err
	}
	key := newDataKey(by)
	if err := key.wrapUnder(ctx, p.current); err != nil {
		return "", err
	}
	err = k.locked(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := rotating(tx); err != nil {
			return err
		}
		if err := insert(ctx, tx, key); err != nil {
			return err
		}
		return audit(ctx, tx, key.kid)
	})
	if err != nil {
		return "", fmt.Errorf("rotate the data key: %w", err)
	}
	return key.kid, nil
}

// field is a setting of a key service that the card can write: never the path
// of a file.
type field struct {
	name                  string
	required, secret, pem bool
	to                    bool // the address that the credential is sent to
}

var kmsFields = map[string][]field{
	"vault": {
		{name: "PROXCENTER_KEK_VAULT_ADDR", required: true, to: true},
		{name: "PROXCENTER_KEK_VAULT_MOUNT"},
		{name: "PROXCENTER_KEK_VAULT_KEY", required: true},
		{name: "PROXCENTER_KEK_VAULT_NAMESPACE"},
		{name: "PROXCENTER_KEK_VAULT_ROLE_ID", required: true},
		{name: "PROXCENTER_KEK_VAULT_SECRET_ID", required: true, secret: true},
		{name: "PROXCENTER_KEK_VAULT_CA_PEM", pem: true},
	},
	"ovh": {
		{name: "PROXCENTER_KEK_OVH_ENDPOINT", required: true, to: true},
		{name: "PROXCENTER_KEK_OVH_OKMS_ID", required: true},
		{name: "PROXCENTER_KEK_OVH_KEY_ID", required: true},
		{name: "PROXCENTER_KEK_OVH_TOKEN", required: true, secret: true},
	},
	"scaleway": {
		{name: "PROXCENTER_KEK_SCALEWAY_REGION", required: true},
		{name: "PROXCENTER_KEK_SCALEWAY_KEY_ID", required: true},
		{name: "PROXCENTER_KEK_SCALEWAY_SECRET_KEY", required: true, secret: true},
	},
}

var pemCertificate = regexp.MustCompile(`(?s)-----BEGIN CERTIFICATE-----.+-----END CERTIFICATE-----`)

const kindSetting = "PROXCENTER_KEK_PROVIDER"

// Configured is the kind that goes back to the configuration of the install.
const Configured = "config"

// KnownKind reports whether SetKEK takes a kind.
func KnownKind(kind string) bool { return kind == Configured || kmsFields[kind] != nil }

// mergeSettings makes the settings of a key service from what the card sent. A
// credential left empty stays as it is stored for the same service at the same
// address: at another one, whoever chose the address would learn it.
func mergeSettings(kind string, input map[string]any, stored map[string]string) (map[string]string, error) {
	out := map[string]string{kindSetting: kind}
	moved := false
	for _, f := range kmsFields[kind] {
		raw, _ := input[f.name].(string)
		value := trim(raw)
		if value == "" && f.secret && stored[kindSetting] == kind {
			if moved {
				return nil, &SettingsError{"The address changed: enter " + f.name + " again"}
			}
			value = stored[f.name]
		}
		moved = moved || f.to && value != stored[f.name]
		switch {
		case value == "" && f.required:
			return nil, &SettingsError{f.name + " is required"}
		case value == "":
			continue
		case f.pem && !pemCertificate.MatchString(value):
			return nil, &SettingsError{f.name + " must be a PEM certificate"}
		}
		out[f.name] = value
	}
	return out, nil
}

// check proves that a key-encrypting key gives back what it wrapped.
func (k *Keys) check(ctx context.Context, s settings) (ref string, err error) {
	p, err := newProvider(s)
	if err != nil {
		return "", &TestError{err}
	}
	probe := make([]byte, 32)
	_, _ = rand.Read(probe) // never fails
	if _, err := proven(ctx, p, probe); err != nil {
		return "", &TestError{err}
	}
	// Two services can have keys of one name. Keys that are wrapped under it stay
	// as they are, so it must open them all.
	rows, err := k.db.Query(ctx, `SELECT kid, wrapped FROM encryption_keys WHERE purpose IN ('dek', 'pepper') AND kek_ref = $1 ORDER BY kid`, p.ref())
	if err != nil {
		return "", fmt.Errorf("read the wrapped keys: %w", err)
	}
	type wrappedKey struct{ KID, Wrapped string }
	stored, err := pgx.CollectRows(rows, pgx.RowToStructByPos[wrappedKey])
	if err != nil {
		return "", fmt.Errorf("read the wrapped keys: %w", err)
	}
	k.mu.Lock()
	held := maps.Clone(k.held)
	k.mu.Unlock()
	for _, row := range stored {
		clear, err := p.unwrap(ctx, row.Wrapped)
		if known, ours := held[row.KID]; err != nil || ours && !bytes.Equal(clear, known.clear) {
			return "", &TestError{errOtherKey}
		}
	}
	return p.ref(), nil
}

var (
	errNotGivenBack = errors.New("the key does not come back")
	errOtherKey     = errors.New("it has another key of the same name, which does not open all stored keys: give the new key another name")
)

// proven wraps a key and checks that it opens again.
func proven(ctx context.Context, p provider, clear []byte) (string, error) {
	wrapped, err := p.wrap(ctx, clear)
	if err != nil {
		return "", err
	}
	back, err := p.unwrap(ctx, wrapped)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(back, clear) {
		return "", errNotGivenBack
	}
	return wrapped, nil
}

const underSQL = `SELECT count(*) FROM encryption_keys WHERE purpose IN ('dek', 'pepper') AND kek_ref = $1`

// Change is what SetKEK did.
type Change struct {
	From, To string // names of key-encrypting keys
	Source   string // "settings" or "config"
}

// SetKEK sets the key-encrypting key from the card, once it is proven to work.
// The keys move to it in the background, when every live process can use it.
func (k *Keys) SetKEK(ctx context.Context, kind string, input map[string]any, by string, audit func(context.Context, pgx.Tx, Change) error) (Change, error) {
	p, sealed, err := k.providers(ctx)
	if err != nil {
		return Change{}, err
	}
	card, err := k.openCard(sealed)
	if err != nil {
		return Change{}, err
	}
	if previous, err := card.previous(k.env); err != nil {
		return Change{}, err
	} else if previous != nil {
		old, err := newProvider(previous)
		if err != nil {
			return Change{}, err
		}
		var left int
		if err := k.db.QueryRow(ctx, underSQL, old.ref()).Scan(&left); err != nil {
			return Change{}, fmt.Errorf("count the keys that have not moved: %w", err)
		}
		if left > 0 {
			return Change{}, ErrChanging
		}
	}

	change := Change{From: p.current.ref(), Source: "config"}
	next := &record{}
	if kind == Configured {
		if change.To, err = k.check(ctx, k.env); err != nil {
			return Change{}, err
		}
	} else {
		change.Source = "settings"
		if next.Current, err = mergeSettings(kind, input, card.Current); err != nil {
			return Change{}, err
		}
		if change.To, err = k.check(ctx, fromCard(k.env, next.Current)); err != nil {
			return Change{}, err
		}
	}
	if change.To != change.From {
		// Keys not moved yet still need the one that is left.
		next.Previous = json.RawMessage(`"base"`)
		if card.Current != nil {
			if next.Previous, err = json.Marshal(card.Current); err != nil {
				return Change{}, err
			}
		}
	}
	err = k.locked(ctx, func(ctx context.Context, tx pgx.Tx) error {
		// Another administrator may have changed it during the check.
		if now, err := readSealed(ctx, tx); err != nil {
			return err
		} else if now != sealed {
			return ErrChanging
		}
		if kind != Configured {
			if has, err := hasRecoveryKey(ctx, tx); err != nil {
				return err
			} else if !has {
				return ErrNoRecoveryKey
			}
		}
		if err := k.storeCard(ctx, tx, next, &by); err != nil {
			return err
		}
		return audit(ctx, tx, change)
	})
	if err != nil {
		return Change{}, fmt.Errorf("set the key-encrypting key: %w", err)
	}
	k.reload(ctx)
	return change, nil
}

// storeCard saves the settings of the card, sealed. Without any, the
// configuration of the install applies.
func (k *Keys) storeCard(ctx context.Context, tx pgx.Tx, card *record, by *string) error {
	if card.Current == nil && card.Previous == nil {
		_, err := tx.Exec(ctx, `DELETE FROM encryption_kek_settings WHERE id = 'kek'`)
		return err
	}
	raw, err := json.Marshal(card)
	if err != nil {
		return err
	}
	key, err := recordKey(k.appSecret)
	if err != nil {
		return err
	}
	sealed, err := secret.Wrap(key, raw)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO encryption_kek_settings (id, sealed, updated_at, updated_by) VALUES ('kek', $1, $2, $3)
		ON CONFLICT (id) DO UPDATE SET sealed = $1, updated_at = $2, updated_by = $3`, sealed, timestamp(), by)
	return err
}

// reload makes this process use a change at once. The change is done, so a
// failure only goes to the log, and the next beat tries again.
func (k *Keys) reload(ctx context.Context) {
	if err := k.Refresh(ctx); err != nil {
		k.log.Error("cannot reload the encryption keys after a change", "error", err)
	}
}

// Status is the state of the keys, for the settings card. It has no key, no
// wrapped key and no credential.
type Status struct {
	Provider    ProviderState  `json:"provider"`
	Form        *Form          `json:"kekForm"`
	Change      *Pending       `json:"kekChange"`
	Active      *string        `json:"activeKid"`
	Keys        []KeyState     `json:"keys"`
	Remaining   map[string]int `json:"remaining"` // values left under each key
	Holders     []Holder       `json:"holders"`
	RecoveryKey bool           `json:"recoveryKey"`
	Blocked     *string        `json:"rewrapBlocked"` // why keys wait before they move
}

// ProviderState names the key-encrypting key, and where its settings are from.
type ProviderState struct {
	Kind   string `json:"kind"`
	Ref    string `json:"ref"`
	Source string `json:"source"`
}

// KeyState is a data key that has not retired.
type KeyState struct {
	KID       string    `json:"kid"`
	State     string    `json:"state"`
	Created   web.Time  `json:"createdAt"`
	Activated *web.Time `json:"activatedAt"`
	By        *string   `json:"createdBy"`
}

// Holder is a live process and the data keys it can use.
type Holder struct {
	Role     string   `json:"role"`
	Node     string   `json:"node"`
	Seen     web.Time `json:"seenAt"`
	KIDs     []string `json:"kids"`
	WritesV2 bool     `json:"writesV2"`
}

// Form fills the form of the card.
type Form struct {
	Kind    string            `json:"kind"`
	Fields  map[string]string `json:"fields"`
	Secrets []string          `json:"secretsSet"`
}

// Pending counts the keys that are not yet under the current key-encrypting
// key.
type Pending struct {
	Pending int `json:"pending"`
}

func formOf(card map[string]string) *Form {
	fields := kmsFields[card[kindSetting]]
	if fields == nil {
		return nil
	}
	f := &Form{Kind: card[kindSetting], Fields: map[string]string{}, Secrets: []string{}}
	for _, field := range fields {
		switch value := card[field.name]; {
		case value == "":
		case field.secret:
			f.Secrets = append(f.Secrets, field.name)
		default:
			f.Fields[field.name] = value
		}
	}
	return f
}

// Status returns the state of the keys.
func (k *Keys) Status(ctx context.Context) (Status, error) {
	p, sealed, err := k.providers(ctx)
	if err != nil {
		return Status{}, err
	}
	card, err := k.openCard(sealed)
	if err != nil {
		return Status{}, err
	}
	s := Status{Provider: ProviderState{Ref: p.current.ref(), Source: "config"}}
	s.Provider.Kind, _, _ = strings.Cut(s.Provider.Ref, ":")
	if card.Current != nil {
		s.Provider.Source, s.Form = "settings", formOf(card.Current)
	}
	failed := func(err error) (Status, error) {
		return Status{}, fmt.Errorf("read the state of the encryption keys: %w", err)
	}
	rows, err := k.db.Query(ctx, `SELECT kid, state, created_at, activated_at, created_by FROM encryption_keys WHERE purpose = 'dek' AND state <> 'retired' ORDER BY created_at`)
	if err != nil {
		return failed(err)
	}
	if s.Keys, err = pgx.CollectRows(rows, pgx.RowToStructByPos[KeyState]); err != nil {
		return failed(err)
	}
	rows, err = k.db.Query(ctx, `SELECT role, node, seen_at, coalesce(kids, '{}'), writes_v2 FROM encryption_key_holders WHERE seen_at >= $1 ORDER BY role, node`, timestamp().Add(-liveFor))
	if err != nil {
		return failed(err)
	}
	if s.Holders, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Holder]); err != nil {
		return failed(err)
	}
	var stale int
	if err := k.db.QueryRow(ctx, `SELECT (SELECT coalesce(jsonb_object_agg(kid, n), '{}') FROM (SELECT kid, sum(remaining) AS n FROM encryption_key_usage GROUP BY kid) u),
			EXISTS (SELECT 1 FROM encryption_keys WHERE purpose = 'recovery-public'),
			(SELECT count(*) FROM encryption_keys WHERE purpose IN ('dek', 'pepper') AND kek_ref <> $1)`, s.Provider.Ref).Scan(&s.Remaining, &s.RecoveryKey, &stale); err != nil {
		return failed(err)
	}
	if stale > 0 {
		s.Change = &Pending{stale}
		if kmsFields[s.Provider.Kind] != nil && !s.RecoveryKey {
			reason := "recovery_key_required"
			s.Blocked = &reason
		}
	}
	if i := slices.IndexFunc(s.Keys, func(key KeyState) bool { return key.State == "active" }); i >= 0 {
		s.Active = &s.Keys[i].KID
	}
	return s, nil
}
