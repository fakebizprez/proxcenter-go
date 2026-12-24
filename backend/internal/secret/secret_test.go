package secret

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

type vectors struct {
	AppSecret, DerivedKekHex, AppsecretKekRef, DekHex, WrappedDek, Pepper, WrappedPepper string
	Kid, Plaintext, V2Ciphertext, LegacyCiphertext, GoV2Ciphertext                       string
}

func load(t *testing.T) (vectors, *Keyring) {
	t.Helper()
	raw, err := os.ReadFile("testdata/kek-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	dek, err := hex.DecodeString(v.DekHex)
	if err != nil {
		t.Fatal(err)
	}
	k, err := NewKeyring(v.AppSecret, map[string][]byte{v.Kid: dek}, v.Kid)
	if err != nil {
		t.Fatal(err)
	}
	return v, k
}

func TestVectorsMatchLegacyCopy(t *testing.T) {
	ours, err := os.ReadFile("testdata/kek-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := os.ReadFile("../../../legacy/frontend/src/lib/crypto/keyring/testdata/kek-vectors.json")
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("the legacy copy has been removed")
	}
	if err != nil || !bytes.Equal(ours, theirs) {
		t.Fatalf("vectors differ from the legacy copy (%v)", err)
	}
}

func TestOpensValuesSealedByNode(t *testing.T) {
	v, k := load(t)
	for name, sealed := range map[string]string{"v2": v.V2Ciphertext, "legacy": v.LegacyCiphertext, "orchestrator v2": v.GoV2Ciphertext} {
		if got, err := k.Decrypt(sealed); err != nil || got != v.Plaintext {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
}

func TestKeyEncryptingKey(t *testing.T) {
	v, _ := load(t)
	kek, err := AppSecretKEK(v.AppSecret)
	if err != nil || hex.EncodeToString(kek) != v.DerivedKekHex {
		t.Fatalf("derived %x, %v", kek, err)
	}
	if AppSecretKEKRef != v.AppsecretKekRef {
		t.Errorf("ref %q, want %q", AppSecretKEKRef, v.AppsecretKekRef)
	}
	if dek, err := Unwrap(kek, v.WrappedDek); err != nil || hex.EncodeToString(dek) != v.DekHex {
		t.Errorf("data key %x, %v", dek, err)
	}
	if pepper, err := Unwrap(kek, v.WrappedPepper); err != nil || string(pepper) != v.Pepper {
		t.Errorf("pepper %q, %v", pepper, err)
	}
}

func TestRoundTrip(t *testing.T) {
	v, current := load(t)
	legacy, err := NewKeyring(v.AppSecret, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	for name, k := range map[string]*Keyring{"v2": current, "legacy": legacy} {
		sealed, err := k.Encrypt("pässword")
		if err != nil || !IsSealed(sealed) || strings.HasPrefix(sealed, "v2:") != (name == "v2") {
			t.Fatalf("%s: %q, %v", name, sealed, err)
		}
		if got, err := current.Decrypt(sealed); err != nil || got != "pässword" {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
}

func TestRefusesBadValues(t *testing.T) {
	v, k := load(t)
	parts := strings.Split(v.LegacyCiphertext, ".")
	for name, value := range map[string]string{
		"empty": "", "clear text": "hunter2", "two parts": "a.b",
		"short tag":   parts[0] + ".AAAA." + parts[2],
		"altered":     parts[0] + "." + parts[1] + ".AAAA" + parts[2][4:],
		"bad v2 kid":  "v2:XYZ:" + v.LegacyCiphertext,
		"wrong key":   "v2:" + v.Kid + ":" + v.LegacyCiphertext,
		"extra colon": v.V2Ciphertext + ":x",
	} {
		if got, err := k.Decrypt(value); err == nil {
			t.Errorf("%s: opened as %q", name, got)
		}
	}
	var unknown *UnknownKeyError
	if _, err := k.Decrypt("v2:ffffffff:" + v.LegacyCiphertext); !errors.As(err, &unknown) || unknown.KID != "ffffffff" {
		t.Errorf("unknown key: %v", err)
	}
	if IsSealed("hunter2") {
		t.Error("clear text reported as sealed")
	}
	if _, err := NewKeyring("", nil, ""); err == nil {
		t.Error("an empty APP_SECRET was accepted")
	}
}

func FuzzDecrypt(f *testing.F) {
	f.Add("v2:0a1b2c3d:AwMDAwMDAwMDAwMD.D9ejYK2h00dZPz8yFU03TQ==.JF33dFrTFeVHSRQLXNwyKcmY8elF")
	f.Add("..")
	k, err := NewKeyring("fuzz", nil, "")
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, value string) { _, _ = k.Decrypt(value) })
}
