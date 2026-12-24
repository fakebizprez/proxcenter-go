package k8s

import (
	"context"
	"encoding/pem"
	"net/http"
	"testing"
)

func TestStay(t *testing.T) {
	local(t)
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/away" {
			t.Errorf("%s was called", r.URL.Path)
		}
		http.Redirect(w, r, "/api/v1/secrets", http.StatusFound)
	})
	if _, err := c.Raw(context.Background(), Request{Path: "/away", Stay: true}, 1000); err == nil {
		t.Error("the redirect counts as an answer")
	}
}

func TestPeer(t *testing.T) {
	local(t)
	s, _ := serve(t, func(_ http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("the credential was shown")
		}
	})
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
	for name, cred := range map[string]Credential{
		"trusted":     {Server: s.URL, CA: ca, Kind: Token, Secret: "tok"},
		"untrusted":   {Server: s.URL, Kind: Token, Secret: "tok"},
		"other name":  {Server: s.URL, CA: ca, ServerName: "other.test", Kind: Token, Secret: "tok"},
		"not checked": {Server: s.URL, Insecure: true, Kind: Token, Secret: "tok"},
	} {
		if got, err := Peer(context.Background(), cred); err != nil || !got.Equal(s.Certificate()) {
			t.Errorf("%s: %v", name, err)
		}
	}
	s.Close()
	if _, err := Peer(context.Background(), Credential{Server: s.URL, Insecure: true, Kind: Token}); Code(err) != Unreachable {
		t.Errorf("a closed server: %v", err)
	}
}
