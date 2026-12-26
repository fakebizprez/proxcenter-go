package server

import (
	"log/slog"
	"testing"

	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// Every area registers its routes here. A route whose token entry does not
// match the allowlist panics, and so does an entry of ours without a route.
func TestEveryRouteRegisters(t *testing.T) {
	env := map[string]string{"APP_SECRET": "unit-secret", "NEXTAUTH_SECRET": "unit-secret", "PROXCENTER_DATA_DIR": t.TempDir()}
	if _, err := New(Config{Getenv: func(k string) string { return env[k] }}, pgtest.New(t), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
}

func TestCheckEnvironment(t *testing.T) {
	for name, tt := range map[string]struct {
		env map[string]string
		ok  bool
	}{
		"nothing set":     {nil, true},
		"HA, no address":  {map[string]string{"HA_ENABLED": "true"}, true},
		"HA":              {map[string]string{"HA_ENABLED": "true", "VIP": "10.0.0.9"}, true},
		"HA, no redirect": {map[string]string{"HA_ENABLED": "true", "VIP": "10.0.0.9", "HA_REDIRECT_DISABLED": "true"}, true},
		"demo":            {map[string]string{"DEMO_MODE": "true"}, false},
	} {
		if err := checkEnvironment(func(k string) string { return tt.env[k] }); (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
