package portal_test

import (
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// TestGuestOfTheProvider opens the pages of a tenant as a super admin who has entered
// it. Some routes answer a super admin with the things of all tenants, and the pages
// must not.
func TestGuestOfTheProvider(t *testing.T) {
	s := portaltest.New(t)
	near := furnish(s)
	selfService(s, "acme", "beta")
	near.Backups([]map[string]any{
		{"id": "theirs", "type": "vzdump", "enabled": 1, "schedule": "03:00", "storage": "vault-beta", "pool": portaltest.Beta, "comment": "Secret job"},
		{"id": "ours", "type": "vzdump", "enabled": 1, "schedule": "02:00", "storage": "vault-production", "pool": portaltest.Production, "comment": "Nightly"},
		{"id": "everything", "type": "vzdump", "enabled": 1, "schedule": "04:00", "storage": "vault-production", "all": 1, "comment": "Job of the provider"},
	}...)
	back(s, portaltest.Production, 100, "web-01", time.Hour, lab.Archive{})
	theirBackup := back(s, portaltest.Beta, 200, "secret-01", time.Hour, lab.Archive{})
	near.Ran("qmstart", 100, time.Hour, time.Second, "OK", "")
	near.Ran("qmstart", 200, time.Hour, time.Second, "OK", "")
	s.As(portaltest.Neighbor).Open(keys+"/tokens/new").Press("Make it", "name", "beta-token", "read", "vms:read").Is(200)
	s.As(portaltest.Neighbor).Open(keys+"/accounts/new").Press("Make it", "name", "beta-bot").Is(200)
	s.As(portaltest.Admin).Open(keys+"/tokens/new").Press("Make it", "name", "acme-token", "read", "vms:read").Is(200)
	var token string
	if err := s.Kit.DB.QueryRow(t.Context(), `SELECT id FROM api_tokens WHERE name = 'beta-token'`).Scan(&token); err != nil {
		t.Fatal(err)
	}

	root := s.As(portaltest.Root)
	root.Open("/portal").Press("Enter of Acme GmbH").Is(200)

	s.Run("access keys", func(s *portaltest.Stage) {
		root.Open(keys).Is(200).Has("acme-token", "You are a guest in Acme GmbH").Lacks("beta-token", "beta-bot", "neighbor@")
		at := keys + "/tokens/" + token
		for _, below := range []string{"", "/renew", "/delete"} {
			root.Open(at + below).Is(404).Lacks("beta-token")
		}
		root.Post(at+"/renew", "tenant", "acme").Is(404).Lacks("pxc_")
		root.Post(at+"/delete", "tenant", "acme", "name", "beta-token").Is(404)
		if s.Count(`SELECT count(*) FROM api_tokens WHERE name = 'beta-token' AND updated_at = created_at`) != 1 {
			s.Error("the token of another tenant was changed")
		}
		one := root.Open(keys).Follow("acme-token").Is(200).Has("admin@example.test")
		one.Follow("Delete the token").Press("Delete the token", "name", "acme-token").Is(200).Has("The token acme-token is deleted.")
	})

	s.Run("networks", func(s *portaltest.Stage) {
		root.Open("/portal/networks").Is(200).Has("Front").Lacks("Hidden", "10.20.2.0")
		root.Open("/portal/networks/beta/hidden").Is(404)
		root.Open("/portal/networks/production/hidden").Is(404).Lacks("10.20.2.0")
		root.Post("/portal/networks/production/hidden/delete", "tenant", "acme", "name", "Hidden").Is(404)
	})

	s.Run("backups", func(s *portaltest.Stage) {
		root.Open("/portal/backups").Is(200).Has("Nightly", "web-01").Lacks("Secret job", "Job of the provider", "secret-01")
		for _, job := range []string{"theirs", "everything"} {
			root.Open("/portal/backups/production/jobs/" + job).Is(404)
			root.Post("/portal/backups/production/jobs/"+job+"/delete", "tenant", "acme", "name", "Secret job").Is(404)
		}
		root.Open("/portal/backups/production/stored/backups/vm/200").Is(404).Lacks("secret-01")
		root.Post("/portal/backups/production/stored/backups/"+strings.ReplaceAll(theirBackup, "/", "%2F")+"/delete", "tenant", "acme", "name", "secret-01").Is(404)
		if len(near.Jobs()) != 3 || len(s.Vaults[portaltest.Beta].Archives()) != 1 {
			s.Error("something of another tenant is gone")
		}
	})

	s.Run("activity", func(s *portaltest.Stage) {
		root.Open("/portal/activity").Is(200).Has("web-01").Lacks("secret-01")
		root.Open("/portal/activity/audit").Is(200).Has("Make an API token", "acme-token").Lacks("beta-token", "beta-bot", "neighbor@")
	})
}
