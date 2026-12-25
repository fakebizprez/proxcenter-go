package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/fakebizprez/proxcenter-go/desktop/client/sealed"
)

// Notes are what people wrote down about a guest. One part may be secret: only
// who knows the passphrase of the tenant can read it, and the server cannot.
type Notes struct {
	Text      string `json:"content"`
	HasSecret bool   `json:"hasSecret"`
	Secret    string `json:"secret"` // encrypted, see package sealed
	May       bool   `json:"secureAllowed"`
}

// Notes reads the notes of a guest.
func (c *Client) Notes(ctx context.Context, r Ref) (Notes, error) {
	return read[Notes](ctx, c, r.key()+"/notes")
}

// SetNotes replaces the open part. The secret one stays.
func (c *Client) SetNotes(ctx context.Context, r Ref, text string) error {
	return noted(c.tell(ctx, http.MethodPut, r.key()+"/notes", map[string]any{"content": text}))
}

// SetSecret replaces the secret part, which must be encrypted, or removes it
// when it is "".
func (c *Client) SetSecret(ctx context.Context, r Ref, block string) error {
	body := map[string]any{"secret": nil}
	if block != "" {
		body["secret"] = block
	}
	return noted(c.tell(ctx, http.MethodPut, r.key()+"/notes", body))
}

var noteWords = map[string]string{
	"too_long":    "The notes are too long. Proxmox keeps 8192 characters for both parts, and the secret one takes more than its text.",
	"conflict":    "Someone else changed the guest meanwhile. Read the notes again, then save once more.",
	"key_changed": "The passphrase was changed meanwhile. Lock the notes and open them with the new one.",
	"key_exists":  "Someone set a passphrase meanwhile. Open the notes with it.",
	"no_key":      "There is no passphrase any more.",
}

func noted(err error) error { return reworded(err, noteWords) }

const secretKey = "/api/v1/secure-notes/key"

// SecretLock is the lock of the secret notes of the tenant.
type SecretLock struct {
	sealed.Lock
	Set   bool `json:"configured"`
	Reset bool `json:"canReset"` // the user may change the passphrase
}

// SecretLock reads the lock.
func (c *Client) SecretLock(ctx context.Context) (SecretLock, error) {
	return read[SecretLock](ctx, c, secretKey)
}

// SetSecretLock gives the tenant its first passphrase.
func (c *Client) SetSecretLock(ctx context.Context, l sealed.Lock) error {
	return noted(c.tell(ctx, http.MethodPost, secretKey, map[string]any{"salt": l.Salt, "iterations": l.Iterations, "proofHash": l.Proof}))
}

// ChangeSecretLock replaces it by one that opens the earlier notes too. proof
// shows that the user knew the passphrase before.
func (c *Client) ChangeSecretLock(ctx context.Context, l sealed.Lock, proof string) error {
	return noted(c.tell(ctx, http.MethodPut, secretKey, map[string]any{"salt": l.Salt, "iterations": l.Iterations, "proofHash": l.Proof, "previousKeys": l.Earlier, "proofSecret": proof}))
}

// DropSecretLock forgets the lock. The notes stay on the guests, and open only
// with the passphrase they were written with.
func (c *Client) DropSecretLock(ctx context.Context) error {
	return noted(c.tell(ctx, http.MethodDelete, secretKey, nil))
}

// RecoveryFile is what one needs next to the passphrase to open earlier notes
// without the server. The script secure-notes-recover.mjs reads it.
func (l SecretLock) RecoveryFile() ([]byte, error) {
	if !l.Set {
		return nil, errors.New(noteWords["no_key"])
	}
	return json.MarshalIndent(map[string]any{"format": "pxc-secure-kit:v1", "salt": l.Salt, "iterations": l.Iterations, "previousKeys": append([]sealed.Earlier{}, l.Earlier...)}, "", "  ")
}
