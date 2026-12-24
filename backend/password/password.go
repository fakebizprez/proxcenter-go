// Package password hashes the passwords of local accounts in the form Node
// reads: argon2id, with the parameters OWASP recommends.
package password

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	memory  = 19456 // KiB
	passes  = 2
	lanes   = 1
	tagSize = 32
)

// Hash returns the text to store for a password.
func Hash(password string) string {
	var salt [16]byte
	_, _ = rand.Read(salt[:]) // never fails
	return hash(password, salt[:])
}

func hash(password string, salt []byte) string {
	tag := argon2.IDKey([]byte(password), salt, passes, memory, lanes, tagSize)
	b64 := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memory, passes, lanes, b64(salt), b64(tag))
}
