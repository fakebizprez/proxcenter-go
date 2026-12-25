package main

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/client/sealed"
)

func TestOpen(t *testing.T) {
	const early, late = "correct horse battery", "staple battery horse"
	first, err := sealed.New(early)
	if err != nil {
		t.Fatal(err)
	}
	note, err := first.Seal("root: s3cret")
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := first.Change(late)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(second.Lock)
	lock := client.SecretLock{Set: true}
	if err := json.Unmarshal(raw, &lock.Lock); err != nil {
		t.Fatal(err)
	}
	recovery, err := lock.RecoveryFile()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	kit := write("kit.json", string(recovery))
	// Proxmox writes a description so: each line after a #, with : and % encoded.
	encoded := strings.ReplaceAll(url.PathEscape(note), ":", "%3A")
	conf := write("100.conf", "#A web server, 100%25\n#"+encoded+"\nboot: order=scsi0\nname: web\n")
	copied := write("copied.txt", "A web server\n\n"+note+"\n")
	none := write("none.conf", "#nothing\nname: web\n")
	for name, tt := range map[string]struct {
		file, kit, passphrase, want string
		err                         error
	}{
		"a configuration":              {conf, "", early, "root: s3cret", nil},
		"copied notes":                 {copied, "", early, "root: s3cret", nil},
		"an earlier note, with kit":    {conf, kit, late, "root: s3cret", nil},
		"the old passphrase, too":      {conf, kit, early, "root: s3cret", nil},
		"an earlier note, alone":       {conf, "", late, "", sealed.ErrPassphrase},
		"a wrong passphrase":           {conf, kit, "something else", "", sealed.ErrPassphrase},
		"no note":                      {none, "", early, "", os.ErrInvalid},
		"a kit that is something else": {conf, conf, late, "", os.ErrInvalid},
	} {
		got, err := open(tt.file, tt.kit, func() (string, error) { return tt.passphrase, nil })
		if got != tt.want || (err == nil) != (tt.err == nil) || tt.err == sealed.ErrPassphrase && !errors.Is(err, tt.err) {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}
