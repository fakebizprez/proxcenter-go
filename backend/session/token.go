package session

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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

func tokenKey(secret string) ([]byte, error) { return purposeKey(secret, "") }

// purposeKey derives the key of one kind of token. NextAuth calls the purpose a
// salt. It is empty for a session, and the name of the cookie for the others.
func purposeKey(secret, purpose string) ([]byte, error) {
	info := "NextAuth.js Generated Encryption Key"
	if purpose != "" {
		info += " (" + purpose + ")"
	}
	return hkdf.Key(sha256.New, []byte(secret), []byte(purpose), info, 32)
}

// tokenHeader is {"alg":"dir","enc":"A256GCM"}.
const tokenHeader = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0"

// seal makes a token that open and NextAuth 4 read. It replaces the times and
// the id of the claims.
func seal(key []byte, content map[string]any, now time.Time, life time.Duration) (string, error) {
	c := maps.Clone(content)
	if c == nil {
		c = map[string]any{}
	}
	delete(c, "nbf")
	c["iat"], c["exp"], c["jti"] = now.Unix(), now.Add(life).Unix(), newUUID()
	clear, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce) // never fails
	sealed := gcm.Seal(nil, nonce, clear, []byte(tokenHeader))
	text, tag := sealed[:len(sealed)-gcm.Overhead()], sealed[len(sealed)-gcm.Overhead():]
	b64 := base64.RawURLEncoding.EncodeToString
	return tokenHeader + ".." + b64(nonce) + "." + b64(text) + "." + b64(tag), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// open decrypts a session token.
func open(key []byte, token string, now time.Time) (*claims, error) {
	clear, err := decrypt(key, token, now)
	if err != nil {
		return nil, err
	}
	var c claims
	if json.Unmarshal(clear, &c) != nil {
		return nil, errToken
	}
	return &c, nil
}

// decrypt returns the claims of a token that is in force: a compact JWE with a
// direct AES-256-GCM key, as NextAuth 4 makes it.
func decrypt(key []byte, token string, now time.Time) ([]byte, error) {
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
	gcm, err := newGCM(key)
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
	return clear, nil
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
