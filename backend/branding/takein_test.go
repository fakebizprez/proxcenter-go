package branding

import (
	"bytes"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestTakeIn(t *testing.T) {
	k := apitest.New(t)
	data := t.TempDir()
	k.Getenv = func(name string) string { return map[string]string{"PROXCENTER_DATA_DIR": data}[name] }
	logo := sample(t, 800, 80)
	outside := filepath.Join(t.TempDir(), "secret.png")
	for file, content := range map[string][]byte{
		filepath.Join(data, "uploads/branding/logo.png"): logo, filepath.Join(data, "uploads/branding/acme/favicon.ICO"): []byte("icon"),
		filepath.Join(data, "uploads/branding/acme/notes.txt"): []byte("x"), filepath.Join(data, "uploads/login-bg/acme/background.jpg"): []byte("picture"),
		outside: []byte("not ours"),
	} {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(data, "uploads/branding/acme/link.png")); err != nil {
		t.Fatal(err)
	}
	stored := func() (out []string) {
		t.Helper()
		if err := k.DB.QueryRow(t.Context(), `SELECT array_agg(concat_ws(' ', tenant_id, kind, slot, ext, content_type) ORDER BY tenant_id, kind, slot) FROM uploaded_assets`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	takeIn(t.Context(), k)
	want := []string{"acme branding favicon ico image/x-icon", "acme login-bg background jpg image/jpeg", "default branding logo png image/png", "default branding logo-email png image/png"}
	if got := stored(); !slices.Equal(got, want) {
		t.Fatalf("stored %q", got)
	}
	small, err := loadAsset(t.Context(), k.DB, "default", "branding", emailSlot)
	if err != nil {
		t.Fatal(err)
	}
	if size, err := png.DecodeConfig(bytes.NewReader(small.Data)); err != nil || size.Width != 400 {
		t.Errorf("the logo for emails: %+v, %v", size, err)
	}
	// What was uploaded since wins.
	apitest.Exec(t, k, `UPDATE uploaded_assets SET data = 'newer' WHERE slot IN ('logo', 'logo-email')`)
	takeIn(t.Context(), k)
	for _, slot := range []string{"logo", emailSlot} {
		if a, err := loadAsset(t.Context(), k.DB, "default", "branding", slot); err != nil || string(a.Data) != "newer" {
			t.Errorf("%s was replaced: %v", slot, err)
		}
	}
	data = filepath.Join(data, "missing")
	takeIn(t.Context(), k) // most installs have no such folder
}
