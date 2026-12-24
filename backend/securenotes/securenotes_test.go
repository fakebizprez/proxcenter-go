package securenotes

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func proof(fill string) (secret, hash string) {
	raw := []byte(strings.Repeat(fill, 32))
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(raw), hex.EncodeToString(sum[:])
}

// The harness masks the hashes, so what is kept and shown is checked here.
func TestKey(t *testing.T) {
	k := apitest.New(t)
	secretA, a := proof("a")
	_, b := proof("b")
	const salt = "AAAAAAAAAAAAAAAAAAAAAA"
	wrapped := strings.Repeat("w", 80)
	call := func(do func(*api.Call) error, in any) (int, map[string]any) {
		t.Helper()
		body, _ := json.Marshal(in)
		c := apitest.Call(t, k, string(body))
		err := do(c)
		var refusal *api.Refusal
		if errors.As(err, &refusal) {
			return refusal.Status, nil
		}
		if err != nil {
			t.Fatal(err)
		}
		w := c.W.(*httptest.ResponseRecorder)
		var out struct{ Data map[string]any }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return w.Code, out.Data
	}
	first := map[string]any{"salt": salt, "iterations": minIterations, "proofHash": a}
	if status, _ := call(create, first); status != 201 {
		t.Fatalf("create: %d", status)
	}
	if status, _ := call(create, map[string]any{"salt": salt, "iterations": minIterations, "proofHash": b}); status != 409 {
		t.Errorf("create another: %d", status)
	}
	if _, data := call(show, nil); data["proofHash"] != a || data["salt"] != salt {
		t.Errorf("the key: %v", data)
	}
	next := map[string]any{"salt": salt, "iterations": minIterations, "proofHash": b, "proofSecret": secretA, "previousKeys": []any{map[string]any{"fingerprint": a[:16], "wrappedKey": wrapped}}}
	if status, _ := call(change, next); status != 200 {
		t.Errorf("change: %d", status)
	}
	if status, _ := call(change, next); status != 409 {
		t.Errorf("change it again with the old proof: %d", status)
	}
	_, data := call(show, nil)
	before, _ := json.Marshal(data["previousKeys"])
	if data["proofHash"] != b || string(before) != `[{"fingerprint":"`+a[:16]+`","wrappedKey":"`+wrapped+`"}]` {
		t.Errorf("the new key: %v", data)
	}
	var rows, leaks int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*), count(*) FILTER (WHERE a::text ~ $1) FROM audit_logs a WHERE resource_type = 'secure_notes_key'`,
		strings.Join([]string{a, b, a[:16], salt, secretA, wrapped}, "|")).Scan(&rows, &leaks); err != nil || rows != 2 || leaks != 0 {
		t.Errorf("%d audit rows, %d with a part of a key, %v", rows, leaks, err)
	}
}
