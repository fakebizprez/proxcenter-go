package session

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// claims is what Node puts in the session cookie.
type claims struct {
	ID            string `json:"id"`
	Email         string `json:"email"`
	SID           string `json:"sid"`
	MustEnroll2FA bool   `json:"mustEnroll2fa"`

	Expires   *float64 `json:"exp"`
	NotBefore *float64 `json:"nbf"`
}

var errToken = errors.New("invalid session token")

const clockTolerance = 15 * time.Second

func tokenKey(secret string) ([]byte, error) {
	return hkdf.Key(sha256.New, []byte(secret), nil, "NextAuth.js Generated Encryption Key", 32)
}

// open decrypts a session token: a compact JWE with a direct AES-256-GCM key,
// as NextAuth 4 makes it.
func open(key []byte, token string, now time.Time) (*claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 5 || parts[1] != "" {
		return nil, errToken
	}
	var raw [5][]byte
	for i, p := range parts {
		var err error
		if raw[i], err = base64.RawURLEncoding.Strict().DecodeString(p); err != nil {
			return nil, errToken
		}
	}
	var header struct {
		Alg  string          `json:"alg"`
		Enc  string          `json:"enc"`
		Zip  string          `json:"zip"`
		Crit json.RawMessage `json:"crit"`
	}
	if json.Unmarshal(raw[0], &header) != nil || header.Alg != "dir" || header.Enc != "A256GCM" || header.Zip != "" || header.Crit != nil {
		return nil, errToken
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw[2]) != gcm.NonceSize() || len(raw[4]) != gcm.Overhead() {
		return nil, errToken
	}
	clear, err := gcm.Open(nil, raw[2], append(raw[3], raw[4]...), []byte(parts[0]))
	if err != nil {
		return nil, errToken
	}
	var c claims
	if json.Unmarshal(clear, &c) != nil {
		return nil, errToken
	}
	seconds := float64(now.Unix())
	if c.Expires == nil || *c.Expires <= seconds-clockTolerance.Seconds() || c.NotBefore != nil && *c.NotBefore > seconds+clockTolerance.Seconds() {
		return nil, errToken
	}
	return &c, nil
}

// cookieValue reads the session cookie, which NextAuth splits into name.0,
// name.1 and so on when it is long.
func cookieValue(r *http.Request, name string) string {
	type chunk struct {
		n     int
		value string
	}
	var chunks []chunk
	for _, c := range r.Cookies() {
		if c.Name == name {
			return c.Value
		}
		if n, ok := strings.CutPrefix(c.Name, name+"."); ok {
			if i, err := strconv.Atoi(n); err == nil {
				chunks = append(chunks, chunk{i, c.Value})
			}
		}
	}
	sort.SliceStable(chunks, func(i, j int) bool { return chunks[i].n < chunks[j].n })
	var b strings.Builder
	for _, c := range chunks {
		b.WriteString(c.value)
	}
	return b.String()
}
