package app

import (
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/client/sealed"
	"github.com/fakebizprez/proxcenter-go/harness"
)

func TestNotes(t *testing.T) {
	w, c, pve, _ := ada(t)
	ctx := t.Context()
	const config = "/nodes/pve1/qemu/100/config"
	var written atomic.Value
	written.Store("")
	has := func(description string) {
		pve.Answer("GET "+config, map[string]any{"name": "web", "cores": 4, "memory": "4096", "digest": "0123456789abcdef0123456789abcdef01234567", "description": description})
	}
	has("")
	for _, method := range []string{"PUT ", "POST "} {
		pve.Answer(method+config, harness.PVEReply(func(form url.Values) any { written.Store(form.Get("description")); return nil }))
	}
	// kept puts what was written on the guest, as Proxmox does.
	kept := func() string { t.Helper(); has(written.Load().(string)); return written.Load().(string) }
	reopen := func() {
		w.click("Load")
		w.click("Notes")
		w.until("Reading…", false)
	}
	w.click("Guests")
	w.until("web", true)
	w.click("web")
	w.click("Details")
	w.click("Notes")
	w.until("Nobody wrote anything yet.", true)
	w.until("Set a passphrase to use them", true)
	w.click("Write notes")
	w.fill("Text of the notes", "Runs the **shop**.")
	w.click("Save notes")
	w.until("The notes are saved", true)
	kept()
	reopen()
	w.until("Runs the shop.", true)

	// The first passphrase, and a secret.
	const passphrase = "correct horse battery"
	w.until("Set a passphrase to use them", true)
	w.click("Set a passphrase")
	w.fill("Passphrase", passphrase)
	w.fill("Once more", passphrase)
	w.picture("notes-passphrase")
	w.click("Set it")
	w.until("This guest has no secret notes yet.", true)
	w.click("Write secret notes")
	w.fill("Text of the secret notes", "root is s3cret")
	w.click("Save secret notes")
	w.until("The secret notes are saved", true)
	if text := kept(); !strings.HasPrefix(text, "Runs the **shop**.\n\n<!-- pxc-secure:v1:") || strings.Contains(text, "s3cret") {
		t.Fatalf("on the guest is %q", text)
	}
	reopen()
	w.until("root is s3cret", true)
	w.picture("notes")
	w.click("Lock")
	w.until("root is s3cret", false)
	w.fill("Passphrase", "wrong horse battery")
	w.click("Open the secret notes")
	w.until("This is not the passphrase.", true)
	w.picture("notes-locked")
	w.overwrite("Passphrase", passphrase)
	w.click("Open the secret notes")
	w.until("root is s3cret", true)

	// Another passphrase opens the notes from before.
	w.click("Change the passphrase")
	w.fill("The passphrase now", passphrase)
	w.fill("The new one", "staple battery horse")
	w.fill("Once more", "staple battery horse")
	w.click("Change it")
	w.until("The passphrase is changed", true)
	w.until("They were written with an earlier passphrase.", true)
	w.click("Lock")
	w.fill("Passphrase", "staple battery horse")
	w.click("Open the secret notes")
	w.until("root is s3cret", true)
	files := w.saves()
	w.click("Save the recovery file")
	w.until("is saved", true)
	if v, _ := files.Load("secret-notes-recovery.json"); !strings.Contains(v.(string), "pxc-secure-kit:v1") {
		t.Errorf("the recovery file is %q", v)
	}

	// A note the web interface wrote before a change of its passphrase.
	var web struct {
		Second     string
		SecondLock sealed.Lock
		FirstNote  string
	}
	raw, err := os.ReadFile("../client/sealed/testdata/web.json")
	if err != nil || json.Unmarshal(raw, &web) != nil {
		t.Fatal(err)
	}
	earlier, _ := json.Marshal(web.SecondLock.Earlier)
	if _, err := w.db.Exec(ctx, `UPDATE secure_notes_keys SET salt = $1, iterations = $2, proof_hash = $3, previous_keys = $4`, web.SecondLock.Salt, web.SecondLock.Iterations, web.SecondLock.Proof, earlier); err != nil {
		t.Fatal(err)
	}
	has("From the web\n\n" + web.FirstNote)
	w.click("Lock")
	reopen()
	w.until("From the web", true)
	w.fill("Passphrase", web.Second)
	w.click("Open the secret notes")
	w.until("日本語", true)
	w.picture("notes-web")
	w.click("Write secret notes")
	w.overwrite("Text of the secret notes", "newer")
	w.click("Save secret notes")
	w.until("Save secret notes", false)
	if text := kept(); !strings.Contains(text, ":"+web.SecondLock.Name()+":") {
		t.Errorf("it was not written with the present key: %q", text)
	}

	// Without a passphrase for the tenant, a note opens with its own.
	reopen()
	w.click("Forget the passphrase")
	w.click("Go on")
	w.until("They were written with another passphrase", true)
	w.fill("Passphrase", web.Second)
	w.click("Open the secret notes")
	w.until("newer", true)
	if l, err := c.SecretLock(ctx); err != nil || l.Set {
		t.Errorf("%+v %v", l, err)
	}
	w.tracked()
}
