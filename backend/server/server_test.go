package server

import (
	"log/slog"
	"slices"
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

// A route that takes keys has a test of its own that sends it twice. Add both
// together, see docs/safe-retries.md.
func TestOnceRoutes(t *testing.T) {
	env := map[string]string{"APP_SECRET": "unit-secret", "NEXTAUTH_SECRET": "unit-secret", "PROXCENTER_DATA_DIR": t.TempDir()}
	s, err := New(Config{Getenv: func(k string) string { return env[k] }}, pgtest.New(t), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"POST /api/v1/admin/database-platforms",                           // TestPlatformOnce in backend/databases
		"POST /api/v1/admin/dns-servers",                                  // TestServers in backend/tenantdns
		"POST /api/v1/admin/dns-servers/{id}/zones",                       // TestVouch
		"POST /api/v1/admin/public-ip-pools",                              // TestPools in backend/publicips
		"POST /api/v1/connections/{id}/backup-jobs",                       // TestCreateOnce in backend/backupjobs
		"POST /api/v1/connections/{id}/guests/{type}/{node}",              // TestCreateOnce in backend/provision
		"POST /api/v1/connections/{id}/guests/{type}/{node}/{vmid}/clone", // TestCloneOnce
		"POST /api/v1/connections/{id}/nodes/{node}/restore",              // TestRestoreOnce
		"POST /api/v1/templates/deploy",                                   // TestDeployOnce in backend/templates
		"POST /api/v1/vdcs/{id}/balancer-certificates",                    // TestCertificates in backend/balancers
		"POST /api/v1/vdcs/{id}/balancers",                                // TestLastPlace in backend/balancers
		"POST /api/v1/vdcs/{id}/databases",                                // TestDatabaseOnce in backend/databases
		"POST /api/v1/vdcs/{id}/dns/zones",                                // TestMakeOnce in backend/tenantdns
		"POST /api/v1/vdcs/{id}/public-ips",                               // TestTakeOne in backend/publicips
	}
	if got := s.Kit().OnceRoutes(); !slices.Equal(slices.Sorted(slices.Values(got)), want) {
		t.Errorf("these routes take keys: %q, want %q", got, want)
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
