package configbackup

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"time"

	"golang.org/x/crypto/scrypt"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const (
	format        = "proxcenter-config-backup"
	formatVersion = 1

	saltSize, nonceSize, tagSize, keySize = 16, 12, 16, 32
)

// The effort to make the key from a passphrase: 32 MiB and about 100 ms.
const costN, costR, costP = 32768, 8, 1

// maxPayload bounds what a file may unpack to. Node cannot hold a longer text.
var maxPayload int64 = 512 << 20

// The reasons a file cannot be opened, as the page knows them.
var (
	errInvalid  = errors.New("invalid-file")
	errVersion  = errors.New("unsupported-version")
	errPassword = errors.New("wrong-passphrase")
)

type kdf struct {
	Name string `json:"name"`
	N    int    `json:"N"`
	R    int    `json:"r"`
	P    int    `json:"p"`
	Salt []byte `json:"salt"`
}

// envelope is the file. Only what is in it stays readable without the
// passphrase, and nothing vouches for the date and the version.
type envelope struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	CreatedAt  string `json:"createdAt"`
	AppVersion string `json:"appVersion"`
	KDF        kdf    `json:"kdf"`
	Cipher     string `json:"cipher"`
	IV         []byte `json:"iv"`
	Tag        []byte `json:"tag"`
	Data       []byte `json:"data"`
}

// seal packs a payload and encrypts it under the passphrase.
func seal(payload any, passphrase, version string, at time.Time) ([]byte, error) {
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	e := json.NewEncoder(z)
	e.SetEscapeHTML(false)
	if err := errors.Join(e.Encode(payload), z.Close()); err != nil {
		return nil, err
	}
	salt, iv := make([]byte, saltSize), make([]byte, nonceSize)
	_, _ = rand.Read(salt) // never fails
	_, _ = rand.Read(iv)
	key, err := scrypt.Key([]byte(passphrase), salt, costN, costR, costP, keySize)
	if err != nil {
		return nil, err
	}
	gcm, err := opener(key, nonceSize)
	if err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, iv, packed.Bytes(), nil)
	split := len(sealed) - tagSize
	return json.Marshal(envelope{
		Format: format, Version: formatVersion, CreatedAt: at.Format("2006-01-02T15:04:05.000Z"), AppVersion: version,
		KDF: kdf{"scrypt", costN, costR, costP, salt}, Cipher: "aes-256-gcm", IV: iv, Tag: sealed[split:], Data: sealed[:split],
	})
}

func opener(key []byte, nonce int) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithNonceSize(block, nonce)
}

// opened is a file whose passphrase was right.
type opened struct {
	payload    loose.Object
	createdAt  any
	appVersion any
}

// open decrypts a file. Its error is one of the reasons above.
func open(file []byte, passphrase string) (o opened, err error) {
	var in loose.Object
	if err := json.Unmarshal(file, &in); err != nil || in["format"] != format {
		return o, errInvalid
	}
	if in["version"] != float64(formatVersion) {
		return o, errVersion
	}
	how, _ := in["kdf"].(map[string]any)
	n, ok1 := loose.Integer(how["N"])
	r, ok2 := loose.Integer(how["r"])
	p, ok3 := loose.Integer(how["p"])
	salt, ok4 := how["salt"].(string)
	iv, ok5 := in["iv"].(string)
	tag, ok6 := in["tag"].(string)
	text, ok7 := in["data"].(string)
	if how["name"] != "scrypt" || !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) {
		return o, errInvalid
	}
	// A forged file must not make the server use up its memory. Node takes some
	// that need 2 GiB, but never writes them.
	const most = 256 << 20
	if n < 2 || n > 1<<20 || n&(n-1) != 0 || r < 1 || r > 16 || p < 1 || p > 4 || 128*n*r > most {
		return o, errInvalid
	}
	key, err := scrypt.Key([]byte(passphrase), unbase64(salt), n, r, p, keySize)
	if err != nil {
		return o, errInvalid
	}
	nonce, check := unbase64(iv), unbase64(tag)
	if len(nonce) == 0 || len(check) != tagSize {
		return o, errPassword
	}
	gcm, err := opener(key, len(nonce))
	if err != nil {
		return o, err
	}
	// Nobody can tell a wrong key from a changed file.
	packed, err := gcm.Open(nil, nonce, append(unbase64(text), check...), nil)
	if err != nil {
		return o, errPassword
	}
	z, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return o, errInvalid
	}
	plain, err := io.ReadAll(io.LimitReader(z, maxPayload+1))
	if err != nil || int64(len(plain)) > maxPayload {
		return o, errInvalid
	}
	d := json.NewDecoder(bytes.NewReader(plain))
	d.UseNumber() // a large number keeps all its digits
	if err := d.Decode(&o.payload); err != nil {
		return o, errInvalid
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return o, errInvalid
	}
	o.createdAt, o.appVersion = in["createdAt"], in["appVersion"]
	return o, nil
}

// unbase64 gives nothing for a text that is damaged. No check passes then.
func unbase64(text string) []byte {
	out, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return nil
	}
	return out
}
