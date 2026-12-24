package nodessh

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

// parseKey reads a private key, with ssh2's error messages. No error carries
// any part of the key.
func parseKey(text, passphrase string) (ssh.Signer, error) {
	text = trim(text)
	if m := ppkPattern.FindStringSubmatch(text); m != nil {
		return parsePPK(m, passphrase)
	}
	signer, err := ssh.ParsePrivateKey([]byte(text))
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) {
		if err != nil {
			return nil, errors.New("Unsupported key format")
		}
		return signer, nil
	}
	openSSH := strings.HasPrefix(text, "-----BEGIN OPENSSH")
	if passphrase == "" {
		if openSSH {
			return nil, errors.New("Encrypted private OpenSSH key detected, but no passphrase given")
		}
		return nil, errors.New("Encrypted OpenSSH private key detected, but no passphrase given")
	}
	signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(text), []byte(passphrase))
	switch {
	case err == nil:
		return signer, nil
	case errors.Is(err, x509.IncorrectPasswordError) && openSSH:
		return nil, errors.New("OpenSSH key integrity check failed -- bad passphrase?")
	case errors.Is(err, x509.IncorrectPasswordError):
		return nil, errors.New("Malformed OpenSSH private key. Bad passphrase?")
	}
	return nil, errors.New("Unsupported key format")
}

// Node also reads PuTTY keys (version 2), so stored ones must keep working. DSA
// is left out: no Proxmox node accepts it any more.
var ppkPattern = regexp.MustCompile(`^PuTTY-User-Key-File-2: (ssh-rsa)\r?\nEncryption: (aes256-cbc|none)\r?\nComment: ([^\r\n]*)\r?\nPublic-Lines: \d+\r?\n([\s\S]+?)\r?\nPrivate-Lines: \d+\r?\n([\s\S]+?)\r?\nPrivate-MAC: ([^\r\n]+)`)

func parsePPK(m []string, passphrase string) (ssh.Signer, error) {
	kind, encryption, comment := m[1], m[2], m[3]
	join := strings.NewReplacer("\r", "", "\n", "")
	public, err1 := base64.StdEncoding.DecodeString(join.Replace(m[4]))
	private, err2 := base64.StdEncoding.DecodeString(join.Replace(m[5]))
	if err1 != nil || err2 != nil {
		return nil, errors.New("Malformed PPK private key")
	}
	if encryption != "none" {
		if passphrase == "" {
			return nil, errors.New("Encrypted PPK private key detected, but no passphrase given")
		}
		if len(private)%aes.BlockSize != 0 {
			return nil, errors.New("Malformed PPK private key")
		}
		var key []byte
		for i := range byte(2) {
			sum := sha1.Sum(append([]byte{0, 0, 0, i}, passphrase...))
			key = append(key, sum[:]...)
		}
		block, err := aes.NewCipher(key[:32])
		if err != nil {
			return nil, errors.New("Malformed PPK private key")
		}
		cipher.NewCBCDecrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(private, private)
	}
	macKey := sha1.Sum([]byte("putty-private-key-file-mac-key" + passphrase))
	mac := hmac.New(sha1.New, macKey[:])
	mac.Write(ssh.Marshal(struct {
		Kind, Encryption, Comment string
		Public, Private           []byte
	}{kind, encryption, comment, public, private}))
	if !hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil))), []byte(m[6])) {
		if encryption != "none" {
			return nil, errors.New("PPK private key integrity check failed -- bad passphrase?")
		}
		return nil, errors.New("PPK private key integrity check failed")
	}
	var pub struct {
		Kind string
		E, N *big.Int
	}
	if ssh.Unmarshal(public, &pub) != nil || !pub.E.IsInt64() || pub.E.BitLen() > 31 {
		return nil, errors.New("Malformed PPK public key")
	}
	var priv struct {
		D, P, Q, Inverse *big.Int
		Padding          []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(private, &priv) != nil {
		return nil, errors.New("Malformed PPK private key")
	}
	key := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: pub.N, E: int(pub.E.Int64())}, D: priv.D, Primes: []*big.Int{priv.P, priv.Q}}
	if key.Validate() != nil {
		return nil, errors.New("Malformed PPK private key")
	}
	key.Precompute()
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil || !bytes.Equal(signer.PublicKey().Marshal(), public) {
		return nil, errors.New("Malformed PPK private key")
	}
	return signer, nil
}
