package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteWhole(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "notes.txt")
	write := func(text string, err error) error {
		return writeWhole(path, func(to io.Writer) error {
			_, _ = io.WriteString(to, text)
			return err
		})
	}
	if err := write("first", nil); err != nil {
		t.Fatal(err)
	}
	broken := errors.New("broken off")
	if err := write("half", broken); !errors.Is(err, broken) {
		t.Error(err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "first" {
		t.Errorf("a file that broke off replaced the old one with %q", raw)
	}
	if left, _ := os.ReadDir(folder); len(left) != 1 {
		t.Errorf("it left %v", left)
	}
}

func TestPagesStayWithTheServer(t *testing.T) {
	server, err := url.Parse("https://px.example:8443")
	if err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]bool{
		"https://px.example:8443/a?b": true, "https://PX.example:8443/": true, "about:blank": true,
		"http://px.example:8443/": false, "https://px.example/": false, "https://px.example:8443.evil.example/": false,
		"https://px.example:8443@evil.example/": false, "javascript:alert(1)": false, "file:///etc/passwd": false,
	} {
		if got := within(server, address); got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
	for _, address := range []string{"file:///etc/passwd", "javascript:alert(1)", "ssh://a"} {
		if web(address) {
			t.Errorf("%s opens in the browser", address)
		}
	}
	certificate := []byte("a certificate")
	sum := sha256.Sum256(certificate)
	own := hex.EncodeToString(sum[:])
	if !trusts(server, own, "px.example", certificate) {
		t.Error("the trusted certificate is refused")
	}
	if trusts(server, "", "px.example", certificate) || trusts(server, own, "evil.example", certificate) || trusts(server, own, "px.example", []byte("another")) {
		t.Error("a certificate nobody trusted is let in")
	}
}
