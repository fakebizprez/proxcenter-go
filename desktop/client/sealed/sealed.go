// Package sealed encrypts the secret notes of guests, and opens them. The server
// never sees the passphrase or the text. The format is that of the web interface
// of the original, in src/lib/secureNotes, so both open the notes of each other:
//
//	passphrase (NFC, trimmed) --PBKDF2-SHA512(salt, iterations)--> 64 bytes
//	  bytes  0 to 31  the key of AES-256-GCM
//	  bytes 32 to 63  the proof. The server keeps its SHA-256, whose first 16 hex
//	                  digits name the key
//
// A note is packed with deflate and encrypted. Everything needed to open it but
// the passphrase stands in a comment in the description of the guest. After a
// change of the passphrase, the new key encrypts the earlier ones, so that no
// note has to be written again.
package sealed

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	// Iterations of PBKDF2 for a new key, as OWASP advises.
	Iterations = 210_000
	// Shortest is the least length of a new passphrase.
	Shortest = 12

	leastIterations = 100_000
	mostIterations  = 10_000_000
	mostEarlier     = 32
	mostText        = 1 << 20 // of an opened note, which guards against a small block that unpacks without end
)

var (
	// ErrPassphrase is the error of a passphrase that opens nothing here.
	ErrPassphrase = errors.New("the passphrase is wrong")
	// ErrChanged is the error of a note that someone changed without the key.
	ErrChanged = errors.New("the note was damaged or changed by someone without the passphrase")
	errBlock   = errors.New("this is no secret note")
)

// Lock is what the server keeps of a key: enough to check a passphrase.
type Lock struct {
	Salt       string    `json:"salt"`
	Iterations int       `json:"iterations"`
	Proof      string    `json:"proofHash"`
	Earlier    []Earlier `json:"previousKeys"`
}

// Name is how notes name the key of the lock.
func (l Lock) Name() string { return l.Proof[:min(16, len(l.Proof))] }

// Earlier is a key from before a change of the passphrase, encrypted with the
// key after it.
type Earlier struct {
	Name string `json:"fingerprint"`
	Key  string `json:"wrappedKey"`
}

// Key opens notes.
type Key struct {
	Lock
	name  string
	bytes []byte
	proof []byte // only of a key made from its passphrase
}

// Name is how notes name the key.
func (k *Key) Name() string { return k.name }

var text64 = base64.RawURLEncoding.Strict()

// clean writes a passphrase as every program does that uses it.
func clean(passphrase string) string {
	return strings.TrimFunc(norm.NFC.String(passphrase), func(r rune) bool { return unicode.IsSpace(r) && r != 0x85 || r == 0xFEFF })
}

// Long reports whether a passphrase is long enough for a new key.
func Long(passphrase string) bool { return utf8.RuneCountInString(clean(passphrase)) >= Shortest }

// derive makes the key of a passphrase.
func derive(passphrase, salt string, iterations int) (*Key, error) {
	raw, err := text64.DecodeString(salt)
	if err != nil || len(raw) != 16 || iterations < leastIterations || iterations > mostIterations {
		return nil, errBlock
	}
	all, err := pbkdf2.Key(sha512.New, clean(passphrase), raw, iterations, 64)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(all[32:])
	k := &Key{Lock: Lock{Salt: salt, Iterations: iterations, Proof: hex.EncodeToString(sum[:])}, bytes: all[:32], proof: all[32:]}
	k.name = k.Lock.Name()
	return k, nil
}

// New makes a key from a new passphrase.
func New(passphrase string) (*Key, error) {
	if !Long(passphrase) {
		return nil, fmt.Errorf("the passphrase needs %d characters or more", Shortest)
	}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	return derive(passphrase, text64.EncodeToString(salt), Iterations)
}

// Open makes the key of a lock from its passphrase. It comes first in the
// result, before the earlier ones it opens.
func (l Lock) Open(passphrase string) ([]*Key, error) {
	k, err := derive(passphrase, l.Salt, l.Iterations)
	if err != nil {
		return nil, err
	}
	if k.Proof != l.Proof {
		return nil, ErrPassphrase
	}
	k.Earlier = l.Earlier
	out := []*Key{k}
	for _, e := range l.Earlier {
		if raw, err := k.unwrap(e); err == nil { // a damaged one opens nothing
			out = append(out, &Key{name: e.Name, bytes: raw})
		}
	}
	return out, nil
}

// Recover makes the earlier keys of a lock whose proof is not known, as in a
// recovery file.
func (l Lock) Recover(passphrase string) ([]*Key, error) {
	k, err := derive(passphrase, l.Salt, l.Iterations)
	if err != nil {
		return nil, err
	}
	l.Proof = k.Proof
	keys, err := l.Open(passphrase)
	if err == nil && len(keys) == 1 && len(l.Earlier) > 0 {
		err = ErrPassphrase
	}
	return keys, err
}

func (k *Key) cipher() cipher.AEAD {
	block, err := aes.NewCipher(k.bytes)
	if err != nil {
		panic(err) // the key always has 32 bytes
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return gcm
}

func about(outer, inner string) []byte { return []byte("pxc-secure-key:v1:" + outer + ":" + inner) }

func nonce() []byte {
	n := make([]byte, 12)
	_, _ = rand.Read(n)
	return n
}

func (k *Key) wrap(name string, raw []byte) Earlier {
	n := nonce()
	return Earlier{name, text64.EncodeToString(k.cipher().Seal(n, n, raw, about(k.name, name)))}
}

func (k *Key) unwrap(e Earlier) ([]byte, error) {
	raw, err := text64.DecodeString(e.Key)
	if err != nil || len(raw) != 12+32+16 {
		return nil, errBlock
	}
	return k.cipher().Open(nil, raw[:12], raw[12:], about(k.name, e.Name))
}

// Change makes the key of another passphrase, which also opens what this one
// does. proof shows the server that the caller had this one.
func (k *Key) Change(passphrase string) (next *Key, proof string, err error) {
	if k.proof == nil {
		return nil, "", ErrPassphrase
	}
	if next, err = New(passphrase); err != nil {
		return nil, "", err
	}
	next.Earlier = []Earlier{next.wrap(k.name, k.bytes)}
	for _, e := range k.Earlier {
		raw, err := k.unwrap(e)
		if err == nil && len(next.Earlier) < mostEarlier {
			next.Earlier = append(next.Earlier, next.wrap(e.Name, raw))
		}
	}
	return next, text64.EncodeToString(k.proof), nil
}

// Note is an encrypted note.
type Note struct {
	Key         string // its name
	Salt        string
	Iterations  int
	nonce, text string
}

var form = regexp.MustCompile(`^<!-- pxc-secure:v1:([0-9a-f]{16}):([A-Za-z0-9_-]{22}):([0-9]{6,8}):([A-Za-z0-9_-]{16}):([A-Za-z0-9_-]+) -->$`)

// Read takes a note apart.
func Read(block string) (Note, error) {
	m := form.FindStringSubmatch(block)
	if m == nil {
		return Note{}, errBlock
	}
	n, _ := strconv.Atoi(m[3])
	if n < leastIterations || n > mostIterations {
		return Note{}, errBlock
	}
	return Note{m[1], m[2], n, m[4], m[5]}, nil
}

func (n Note) head() []byte {
	return fmt.Appendf(nil, "pxc-secure:v1:%s:%s:%d", n.Key, n.Salt, n.Iterations)
}

// Unlock makes the key of this note alone from its passphrase, such as of a note
// that came with a guest from somewhere else.
func (n Note) Unlock(passphrase string) (*Key, error) {
	k, err := derive(passphrase, n.Salt, n.Iterations)
	if err == nil && k.name != n.Key {
		return nil, ErrPassphrase
	}
	return k, err
}

// Open decrypts a note.
func (k *Key) Open(n Note) (string, error) {
	if n.Key != k.name {
		return "", ErrPassphrase
	}
	iv, err1 := text64.DecodeString(n.nonce)
	raw, err2 := base64.RawURLEncoding.DecodeString(n.text)
	if err1 != nil || err2 != nil {
		return "", ErrChanged
	}
	packed, err := k.cipher().Open(nil, iv, raw, n.head())
	if err != nil {
		return "", ErrChanged
	}
	out, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(packed)), mostText+1))
	if err != nil || len(out) > mostText {
		return "", ErrChanged
	}
	return string(out), nil
}

// Seal encrypts a note, as it is stored on the guest.
func (k *Key) Seal(text string) (string, error) {
	if k.proof == nil {
		return "", errors.New("an earlier key only opens notes")
	}
	var packed bytes.Buffer
	w, err := flate.NewWriter(&packed, flate.BestCompression)
	if err == nil {
		_, err = io.WriteString(w, text)
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		return "", err
	}
	n, iv := Note{Key: k.name, Salt: k.Salt, Iterations: k.Iterations}, nonce()
	return fmt.Sprintf("<!-- pxc-secure:v1:%s:%s:%d:%s:%s -->", n.Key, n.Salt, n.Iterations, text64.EncodeToString(iv), text64.EncodeToString(k.cipher().Seal(nil, iv, packed.Bytes(), n.head()))), nil
}
