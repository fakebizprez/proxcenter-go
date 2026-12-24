package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"testing"
)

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
