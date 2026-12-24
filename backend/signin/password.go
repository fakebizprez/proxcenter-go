package signin

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
)

// What a new password is hashed with: argon2id, as OWASP advises.
const (
	hashMemory  = 19456 // KiB
	hashPasses  = 2
	hashThreads = 1
	hashLength  = 32
)

// hashing lets four hashes run at a time, as in Node: each needs 19 MiB, and
// anyone can ask for one.
var hashing = make(chan struct{}, 4)

func argon(password string, salt []byte, passes, memory uint32, threads uint8, length uint32) []byte {
	hashing <- struct{}{}
	defer func() { <-hashing }()
	return argon2.IDKey([]byte(password), salt, passes, memory, threads, length)
}

type argonHash struct {
	memory, passes, threads int
	salt, tag               []byte
}

var phc = regexp.MustCompile(`^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$`)

// parseHash reads a stored argon2 hash. The limits keep a planted one from
// using up the memory of the server.
func parseHash(stored string) (h argonHash, ok bool) {
	m := phc.FindStringSubmatch(stored)
	if m == nil {
		return h, false
	}
	var errs [5]error
	h.memory, errs[0] = strconv.Atoi(m[1])
	h.passes, errs[1] = strconv.Atoi(m[2])
	h.threads, errs[2] = strconv.Atoi(m[3])
	h.salt, errs[3] = base64.RawStdEncoding.DecodeString(m[4])
	h.tag, errs[4] = base64.RawStdEncoding.DecodeString(m[5])
	for _, err := range errs {
		if err != nil {
			return h, false
		}
	}
	return h, h.memory <= 262144 && h.memory >= 8*h.threads && h.passes >= 1 && h.passes <= 10 && h.threads >= 1 && h.threads <= 8 &&
		len(h.salt) >= 8 && len(h.tag) >= 4 && len(h.tag) <= 64
}

// HashPassword returns a password in the form the database keeps.
func HashPassword(password string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt) // never fails
	tag := argon(password, salt, hashPasses, hashMemory, hashThreads, hashLength)
	b64 := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", hashMemory, hashPasses, hashThreads, b64(salt), b64(tag))
}

// CheckPassword reports whether a password belongs to a stored hash, which is
// argon2id or the PBKDF2 of older versions.
func CheckPassword(password, stored string) bool {
	if !strings.HasPrefix(stored, "$argon2id$") {
		return checkSalted(password, stored, 100000)
	}
	h, ok := parseHash(stored)
	if !ok {
		return false
	}
	tag := argon(password, h.salt, uint32(h.passes), uint32(h.memory), uint8(h.threads), uint32(len(h.tag)))
	return subtle.ConstantTimeCompare(tag, h.tag) == 1
}

// outdated reports whether a hash is weaker than, or not of, today's form.
func outdated(stored string) bool {
	h, ok := parseHash(stored)
	return !ok || h.memory != hashMemory || h.passes != hashPasses || h.threads != hashThreads || len(h.tag) != hashLength
}

// saltedHash is PBKDF2-SHA512 in the form "salt:hash", both in hexadecimal. The
// text of the salt is the salt.
func saltedHash(clear, salt string, rounds int) string {
	key, err := pbkdf2.Key(sha512.New, clear, []byte(salt), rounds, 64)
	if err != nil {
		panic(err) // only for a key length that is not valid
	}
	return hex.EncodeToString(key)
}

func checkSalted(clear, stored string, rounds int) bool {
	parts := strings.Split(stored, ":")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(saltedHash(clear, parts[0], rounds)), []byte(parts[1])) == 1
}

var unusable = sync.OnceValue(func() string { return HashPassword(rand.Text()) })

// burn takes as long as checking a password, so that the time of an answer does
// not tell which accounts exist.
func burn(password string) { CheckPassword(password, unusable()) }

const idLetters = "useandom-26T198340PX75pxJACKVERYMINDBUSHWOLF_GQZbfghjklqvwyzrict"

// newID returns a random id in the form nanoid has.
func newID(length int) string {
	b := make([]byte, length)
	_, _ = rand.Read(b) // never fails
	for i := range b {
		b[i] = idLetters[b[i]&63]
	}
	return string(b)
}
