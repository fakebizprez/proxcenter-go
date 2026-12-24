package keyring

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/secret"
)

// provider is a key-encrypting key. It wraps the data keys and the pepper, and
// never reaches the database.
type provider interface {
	// ref names it in encryption_keys.kek_ref.
	ref() string
	wrap(ctx context.Context, clear []byte) (string, error)
	unwrap(ctx context.Context, wrapped string) ([]byte, error)
}

// settings reads one setting by the name of its environment variable.
type settings func(name string) string

// trimmed reads a setting without the space around it.
func (s settings) trimmed(name string) string { return trim(s(name)) }

// trim removes what JavaScript's trim does, a byte order mark included.
func trim(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || r == '\ufeff' })
}

func newProvider(s settings) (provider, error) {
	kind := s("PROXCENTER_KEK_PROVIDER")
	if kind == "" {
		kind = "appsecret"
	}
	switch kind = trim(kind); kind {
	case "appsecret":
		key, err := secret.AppSecretKEK(s("APP_SECRET"))
		if err != nil {
			return nil, err
		}
		return &local{secret.AppSecretKEKRef, key}, nil
	case "file":
		path := s("PROXCENTER_KEK_FILE")
		if path == "" {
			return nil, errors.New("PROXCENTER_KEK_FILE is required by the file KEK provider")
		}
		return newFile(path)
	case "vault", "openbao":
		return newVault(s)
	case "ovh":
		return newOVH(s)
	case "scaleway":
		return newScaleway(s)
	}
	return nil, fmt.Errorf("unknown KEK provider %s", kind)
}

// local is a key-encrypting key held in this process.
type local struct {
	name string
	key  []byte
}

func (l *local) ref() string { return l.name }

func (l *local) wrap(_ context.Context, clear []byte) (string, error) {
	return secret.Wrap(l.key, clear)
}

func (l *local) unwrap(_ context.Context, wrapped string) ([]byte, error) {
	return secret.Unwrap(l.key, wrapped)
}

// newFile reads a key of 32 raw bytes or 64 hex characters, and names it by
// its fingerprint.
func newFile(path string) (provider, error) {
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the KEK file: %w", err)
	}
	if len(key) != 32 {
		key, err = hex.DecodeString(trim(string(key)))
		if err != nil || len(key) != 32 {
			return nil, errors.New("invalid KEK file: expected 32 bytes or 64 hex characters")
		}
	}
	sum := sha256.Sum256(key)
	return &local{"file:" + hex.EncodeToString(sum[:4]), key}, nil
}

// providers are the key-encrypting keys this process can use.
type providers struct {
	current provider   // wraps new keys
	all     []provider // current, then the ones being left
}

func (p *providers) byRef(ref string) provider {
	for _, q := range p.all {
		if q.ref() == ref {
			return q
		}
	}
	return nil
}

func (p *providers) refs() []string {
	var refs []string
	for _, q := range p.all {
		refs = append(refs, q.ref())
	}
	return refs
}

// record is what the settings card stored.
type record struct {
	Current map[string]string `json:"current"` // nil means the environment
	// Previous is still in use by keys that have not moved: settings, or
	// "base" for the environment.
	Previous json.RawMessage `json:"previous"`
}

func openRecord(appSecret, sealed string) (*record, error) {
	key, err := hkdf.Key(sha256.New, []byte(appSecret), nil, "proxcenter/kek-settings/v1", 32)
	if err != nil {
		return nil, err
	}
	clear, err := secret.Unwrap(key, sealed)
	if err != nil {
		return nil, err
	}
	var r record
	if err := json.Unmarshal(clear, &r); err != nil {
		return nil, errors.New("the record is not readable") // the cause can quote a credential
	}
	return &r, nil
}

// loadProviders makes the providers when there are none yet or the settings
// card changed. Otherwise it keeps them: a key file may be gone after the
// start, and a remote provider holds its login.
func (k *Keys) loadProviders(ctx context.Context) error {
	var sealed string
	err := k.db.QueryRow(ctx, `SELECT sealed FROM encryption_kek_settings WHERE id = 'kek'`).Scan(&sealed)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("read the key-encrypting key settings: %w", err)
	}
	if k.kek != nil && k.sealed == sealed {
		return nil
	}
	card := &record{}
	if err == nil {
		if card, err = openRecord(k.appSecret, sealed); err != nil {
			return errors.New("the key-encrypting key set from the settings cannot be read with this APP_SECRET")
		}
	}
	kek, err := resolve(k.env, card)
	if err != nil {
		return err
	}
	k.kek, k.sealed = kek, sealed
	return nil
}

func resolve(env settings, card *record) (*providers, error) {
	// A key service set from the card uses its own settings only.
	fromCard := func(m map[string]string) settings {
		return func(name string) string {
			if v, ok := m[name]; ok || name != "APP_SECRET" {
				return v
			}
			return env(name)
		}
	}
	first := env
	if card.Current != nil {
		first = fromCard(card.Current)
	}
	from := []settings{first}
	if kind := env.trimmed("PROXCENTER_KEK_PREVIOUS_PROVIDER"); kind != "" {
		from = append(from, func(name string) string {
			switch name {
			case "PROXCENTER_KEK_PROVIDER":
				return kind
			case "PROXCENTER_KEK_FILE":
				return env("PROXCENTER_KEK_PREVIOUS_FILE")
			}
			return env(name)
		})
	}
	switch previous := string(card.Previous); previous {
	case "", "null", `""`:
	case `"base"`:
		from = append(from, env)
	default:
		var m map[string]string
		if json.Unmarshal(card.Previous, &m) != nil {
			return nil, errors.New("the previous key-encrypting key settings are not readable")
		}
		from = append(from, fromCard(m))
	}
	p := &providers{}
	for _, s := range from {
		q, err := newProvider(s)
		if err != nil {
			return nil, err
		}
		if p.byRef(q.ref()) == nil {
			p.all = append(p.all, q)
		}
	}
	p.current = p.all[0]
	return p, nil
}
