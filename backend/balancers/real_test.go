package balancers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"maps"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// program finds a program of the machines on this computer, or skips the test.
func program(t *testing.T, name string) string {
	t.Helper()
	for _, folder := range []string{"/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/"} {
		if _, err := os.Stat(folder + name); err == nil {
			return folder + name
		}
	}
	t.Skipf("%s is not installed", name)
	return ""
}

// selfMade returns a certificate with its key, as one file.
func selfMade(t *testing.T, names ...string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	about := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	raw, err := x509.CreateCertificate(rand.Reader, about, about, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret})...)
}

// The programs of Ubuntu 24.04 read what this one writes.
func TestRealPrograms(t *testing.T) {
	folder := t.TempDir()
	sums := map[string]string{}
	for _, id := range []string{one, two} {
		file := selfMade(t, id[len(id)-2:]+".example.test")
		sums[id] = sumOf(string(file))
		if err := os.WriteFile(filepath.Join(folder, sums[id]+".pem"), file, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(folder, "state"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func(t *testing.T, text string, command ...string) (string, error) {
		file := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.CommandContext(t.Context(), command[0], append(command[1:], file)...).CombinedOutput()
		return string(out), err
	}
	t.Run("haproxy", func(t *testing.T) {
		haproxy := program(t, "haproxy")
		for _, name := range slices.Sorted(maps.Keys(examples())) {
			s := examples()[name]
			s.Certificates = sums
			text, _, err := s.haproxy()
			if err != nil {
				t.Fatal(err)
			}
			text = strings.ReplaceAll(text, secretFolder, folder)
			if out, err := read(t, text, haproxy, "-c", "-f"); err != nil || strings.TrimSpace(out) != "Configuration file is valid" {
				t.Errorf("HAProxy says about %s: %v\n%s", name, err, out)
			}
			if out, err := read(t, text+"    nonsense\n", haproxy, "-c", "-f"); err == nil {
				t.Errorf("HAProxy takes nonsense in %s: %s", name, out)
			}
		}
	})
	t.Run("keepalived", func(t *testing.T) {
		text, err := placeOf().keepalived()
		if err != nil {
			t.Fatal(err)
		}
		// It wants the cards of the file to be there, so it gets a network of its own.
		// Without root it cannot see that pkill belongs to root, and says so.
		command, note := []string{"unshare", "--net"}, ""
		if os.Geteuid() != 0 {
			command, note = append(command, "--user", "--map-root-user"), "Disabling track script haproxy due to insecure"
		}
		command = append(command, "sh", "-c", `ip link add ens18 type veth peer name ens19 && exec "$@"`, "sh")
		if out, err := exec.CommandContext(t.Context(), command[0], append(slices.Clone(command[1:]), "true")...).CombinedOutput(); err != nil {
			t.Skipf("no network of its own here: %s", out)
		}
		command = append(command, program(t, "keepalived"), "-t", "-f")
		if out, err := read(t, text, command...); (err != nil) != (note != "") || strings.TrimSpace(out) != note {
			t.Errorf("keepalived says: %v\n%s", err, out)
		}
		if out, err := read(t, text+"nonsense\n", command...); err == nil || !strings.Contains(out, "nonsense") {
			t.Errorf("keepalived takes nonsense: %s", out)
		}
	})
}
