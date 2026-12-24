// Package secret seals and opens the credentials stored in the database, in
// the formats the Node server uses, so each server reads what the other wrote.
//
//	legacy  iv.tag.data           AES-256-GCM under sha256(APP_SECRET)
//	v2      v2:<kid>:iv.tag.data  AES-256-GCM under the data key <kid>
//
// Ported from legacy/frontend/src/lib/crypto.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

const (
	// AppSecretKEKRef names the key-encrypting key derived from APP_SECRET in
	// encryption_keys.kek_ref.
	AppSecretKEKRef  = "appsecret:v1"
	appSecretKEKInfo = "proxcenter/kek/appsecret/v1"

	ivSize  = 12
	tagSize = 16
)

var (
	kidPattern     = regexp.MustCompile(`^[0-9a-f]{8}$`)
	payloadPattern = regexp.MustCompile(`^[A-Za-z0-9+/]{16}\.[A-Za-z0-9+/]{22}==\.[A-Za-z0-9+/]+={0,2}$`)

	// ErrInvalidPayload means the value is not in a sealed format.
	ErrInvalidPayload = errors.New("invalid secret payload")
)

// UnknownKeyError names a data key this process does not hold. The caller
// should reload the keyring. It never carries the value.
type UnknownKeyError struct{ KID string }

func (e *UnknownKeyError) Error() string { return "unknown key " + e.KID }

// Keyring opens and seals values. It is immutable: a reload builds a new one.
type Keyring struct {
	legacy [32]byte
	keys   map[string][]byte
	active string
}

// NewKeyring returns a keyring holding the given data keys. active may be
// empty, in which case new values use the legacy format, as Node does before
// its first data key is active.
func NewKeyring(appSecret string, keys map[string][]byte, active string) (*Keyring, error) {
	if appSecret == "" {
		return nil, errors.New("APP_SECRET is missing")
	}
	held := make(map[string][]byte, len(keys))
	for kid, key := range keys {
		if !kidPattern.MatchString(kid) {
			return nil, fmt.Errorf("invalid key id %q", kid)
		}
		if len(key) != 32 {
			return nil, fmt.Errorf("key %s has %d bytes, want 32", kid, len(key))
		}
		held[kid] = append([]byte(nil), key...)
	}
	if active != "" && held[active] == nil {
		return nil, &UnknownKeyError{KID: active}
	}
	return &Keyring{legacy: sha256.Sum256([]byte(appSecret)), keys: held, active: active}, nil
}

// Active is the id of the data key that seals, or empty.
func (k *Keyring) Active() string { return k.active }

// KIDs are the ids of all data keys.
func (k *Keyring) KIDs() []string { return slices.Sorted(maps.Keys(k.keys)) }

// KeyID returns the id of the data key a value is sealed under. It is empty for
// one sealed under APP_SECRET.
func KeyID(value string) string {
	kid, _, ok := parseV2(value)
	if !ok {
		return ""
	}
	return kid
}

// Encrypt seals plain under the active data key.
func (k *Keyring) Encrypt(plain string) (string, error) {
	if k.active == "" {
		return seal(k.legacy[:], []byte(plain))
	}
	payload, err := seal(k.keys[k.active], []byte(plain))
	if err != nil {
		return "", err
	}
	return "v2:" + k.active + ":" + payload, nil
}

// Decrypt opens a value in either format.
func (k *Keyring) Decrypt(value string) (string, error) {
	if kid, payload, ok := parseV2(value); ok {
		key := k.keys[kid]
		if key == nil {
			return "", &UnknownKeyError{KID: kid}
		}
		plain, err := open(key, payload)
		return string(plain), err
	}
	plain, err := open(k.legacy[:], value)
	return string(plain), err
}

// IsSealed reports whether value is in a sealed format. Clear text never is.
func IsSealed(value string) bool {
	_, _, v2 := parseV2(value)
	return v2 || payloadPattern.MatchString(value)
}

// AppSecretKEK derives the key-encrypting key that wraps the data keys on an
// install without an external key service.
func AppSecretKEK(appSecret string) ([]byte, error) {
	if appSecret == "" {
		return nil, errors.New("APP_SECRET is missing")
	}
	return hkdf.Key(sha256.New, []byte(appSecret), nil, appSecretKEKInfo, 32)
}

// Unwrap opens a data key or the pepper stored in encryption_keys.
func Unwrap(kek []byte, wrapped string) ([]byte, error) { return open(kek, wrapped) }

// Wrap seals a data key or the pepper for encryption_keys.
func Wrap(kek, clear []byte) (string, error) { return seal(kek, clear) }

func parseV2(value string) (kid, payload string, ok bool) {
	rest, found := strings.CutPrefix(value, "v2:")
	if !found {
		return "", "", false
	}
	kid, payload, found = strings.Cut(rest, ":")
	return kid, payload, found && kidPattern.MatchString(kid) && payloadPattern.MatchString(payload)
}

func aead(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(key, plain []byte) (string, error) {
	gcm, err := aead(key)
	if err != nil {
		return "", err
	}
	iv := make([]byte, ivSize)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, iv, plain, nil)
	data, tag := sealed[:len(plain)], sealed[len(plain):]
	b64 := base64.StdEncoding.EncodeToString
	return b64(iv) + "." + b64(tag) + "." + b64(data), nil
}

func open(key []byte, payload string) ([]byte, error) {
	parts := strings.Split(payload, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidPayload
	}
	var raw [3][]byte
	for i, part := range parts {
		b, err := base64.StdEncoding.DecodeString(part)
		if err != nil || len(b) == 0 {
			return nil, ErrInvalidPayload
		}
		raw[i] = b
	}
	iv, tag, data := raw[0], raw[1], raw[2]
	if len(iv) != ivSize || len(tag) != tagSize {
		return nil, ErrInvalidPayload
	}
	gcm, err := aead(key)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, iv, append(data, tag...), nil)
	if err != nil {
		return nil, errors.New("secret cannot be opened with this key")
	}
	return plain, nil
}
