package client

import (
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

const pod = `{"metadata":{"name":"web","namespace":"shop"},"spec":{"containers":[{"name":"web","image":"nginx","securityContext":{"privileged":true}}]}}`

func TestCompliance(t *testing.T) {
	kube, shop := servertest.AuditedKube(t)
	kube.Put(t, "/api/v1/namespaces/shop", `{"metadata":{"name":"shop"}}`, "/api/v1/namespaces/shop/pods/web", pod)
	c, _, id := billed(t, shop)
	ctx := t.Context()
	all, err := c.Audited(ctx)
	if err != nil || len(all) != 2 || all[0] != (Audited{id, "lab", false}) || all[1] != (Audited{"shop", "shop", true}) {
		t.Fatalf("what can be checked: %+v %v", all, err)
	}
	for i, known := range [][]Known{KnownChecks, KnownClusterChecks} {
		on := all[i]
		h, err := c.Hardening(ctx, on, "", false)
		if err != nil || len(h.Checks) != len(known) || h.At.IsZero() {
			t.Fatalf("%s: %d checks of %d, read %v, %v", on.Name, len(h.Checks), len(known), h.At, err)
		}
		bad := ""
		for j, k := range h.Checks {
			if want := known[j]; k.ID != want.ID || k.Group != want.Group || !strings.HasSuffix(k.Advice, ".") {
				t.Errorf("check %+v, the app knows %+v", k, want)
			}
			if k.Status == Failed && bad == "" {
				bad = k.ID
			}
		}
		if bad == "" {
			t.Fatalf("%s: nothing fails", on.Name)
		}
		standing := func() Check {
			h, err := c.Hardening(ctx, on, "", true)
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range h.Checks {
				if k.ID == bad {
					return k
				}
			}
			t.Fatalf("no %s", bad)
			return Check{}
		}
		refusedWith(t, c.Accept(ctx, on, bad, "short", nil), 400, "at least 10")
		past, soon := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
		refusedWith(t, c.Accept(ctx, on, bad, "Agreed with the board.", &past), 400, "future")
		if err := c.Accept(ctx, on, bad, "Agreed with the board.", &soon); err != nil {
			t.Fatal(err)
		}
		if k := standing(); k.Status != Accepted || k.Accepted == nil || k.Accepted.By != "ada@example.test" || k.Accepted.Why != "Agreed with the board." || k.Accepted.Until == nil {
			t.Errorf("accepted: %+v", k)
		}
		if err := c.Withdraw(ctx, on, bad); err != nil {
			t.Fatal(err)
		}
		if k := standing(); k.Status != Failed || k.Accepted != nil {
			t.Errorf("withdrawn: %+v", k)
		}
		refusedWith(t, c.Withdraw(ctx, on, bad), 404, "No risk acceptance")

		by, err := c.Standings(ctx, on)
		if err != nil || len(by) == 0 || by[0].Name() == by[0].Framework || by[0].Total == 0 || len(by[0].Controls) != by[0].Total {
			t.Fatalf("frameworks: %d %v", len(by), err)
		}
		if _, _, err := c.Report(ctx, on, by[0].Framework); err == nil || !strings.Contains(err.Error(), "cannot make PDF files") {
			t.Errorf("without a printer: %v", err)
		}
	}
	servertest.Printer(t)
	for _, on := range all {
		name, pdf, err := c.Report(ctx, on, "iso-27001-2022")
		if err != nil || !strings.HasSuffix(name, ".pdf") || !strings.HasPrefix(string(pdf), "%PDF") || !strings.Contains(string(pdf), on.Name) {
			t.Errorf("report %q of %d bytes: %v", name, len(pdf), err)
		}
	}
	_, _, err = c.Report(ctx, all[0], "none")
	refusedWith(t, err, 400, "unknown framework")

	h, err := c.Hardening(ctx, all[1], "", false)
	if err != nil {
		t.Fatal(err)
	}
	if k := h.Checks[0]; k.Affected != 1 || len(k.Findings) != 1 || k.Findings[0].Namespace != "shop" || k.Findings[0].Container != "web" {
		t.Errorf("what fails: %+v", k)
	}
	_, err = c.Hardening(ctx, Audited{ID: "none", Kubernetes: true}, "", false)
	refusedWith(t, err, 404, "")
}

// A cluster that cannot be reached is named so, and not with a code.
func TestUnreadableCluster(t *testing.T) {
	kube, shop := servertest.AuditedKube(t)
	kube.Close()
	c, _, _ := billed(t, shop)
	_, err := c.Hardening(t.Context(), Audited{ID: "shop", Kubernetes: true}, "", false)
	refusedWith(t, err, 502, "could not be reached")
}

func TestSelections(t *testing.T) {
	c, _, id := billed(t)
	ctx, lab := t.Context(), Audited{ID: id, Name: "lab"}
	refusedWith(t, c.SaveSelection(ctx, Selection{}), 400, "Name is required")
	refusedWith(t, c.SaveSelection(ctx, Selection{Name: "Else", Cluster: "none"}), 404, "Connection not found")
	if err := c.SaveSelection(ctx, Selection{Name: "Few", Description: "Two checks", Cluster: id, Checks: []Weighed{{ID: "root_tfa", Weight: 2}, {ID: "backup_schedule", Weight: 1}}}); err != nil {
		t.Fatal(err)
	}
	all, err := c.Selections(ctx)
	if err != nil || len(all) != 1 || all[0].Name != "Few" || all[0].Cluster != id || bool(all[0].Used) {
		t.Fatalf("selections %+v %v", all, err)
	}
	few, err := c.Selection(ctx, all[0].ID)
	if err != nil || len(few.Checks) != 2 {
		t.Fatalf("selection %+v %v", few, err)
	}
	if err := c.UseSelection(ctx, few, true); err != nil {
		t.Fatal(err)
	}
	if h, err := c.Hardening(ctx, lab, "", false); err != nil || len(h.Checks) != 2 || h.Selection != few.ID {
		t.Errorf("with a selection: %+v %v", h, err)
	}
	few.Name, few.Checks = "One", few.Checks[:1]
	if err := c.SaveSelection(ctx, few); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Selection(ctx, few.ID); err != nil || v.Name != "One" || len(v.Checks) != 1 || !bool(v.Used) {
		t.Errorf("changed: %+v %v", v, err)
	}
	if err := c.UseSelection(ctx, few, false); err != nil {
		t.Fatal(err)
	}
	if h, err := c.Hardening(ctx, lab, "pve1", false); err != nil || len(h.Checks) >= len(KnownChecks) || len(h.Checks) < 10 || h.Selection != "" {
		t.Errorf("a node without a selection: %d checks, %q, %v", len(h.Checks), h.Selection, err)
	}
	if err := c.DeleteSelection(ctx, few); err != nil {
		t.Fatal(err)
	}
	refusedWith(t, c.DeleteSelection(ctx, few), 404, "Profile not found")
}

func TestSignInRules(t *testing.T) {
	c, _, id := billed(t, `INSERT INTO login_throttles (kind, key, failed_count, first_failed_at, last_failed_at, locked_until) VALUES ('ip', '192.0.2.7', 21, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC' + interval '1 hour')`)
	ctx := t.Context()
	r, err := c.SignInRules(ctx)
	if err != nil || r.PasswordLength == 0 || r.AuditDays < 30 || r.AtOnce == 0 {
		t.Fatalf("rules %+v %v", r, err)
	}
	next := r
	next.PasswordLength, next.Special, next.KeepMinutes = 14, true, 15
	if err := c.SetSignInRules(ctx, next); err != nil {
		t.Fatal(err)
	}
	if got, err := c.SignInRules(ctx); err != nil || got != next {
		t.Errorf("saved %+v %v, want %+v", got, err, next)
	}
	bad := next
	bad.AuditDays = 7
	refusedWith(t, c.SetSignInRules(ctx, bad), 400, "at least 30")
	bad = next
	bad.SecondFactor = true
	refusedWith(t, c.SetSignInRules(ctx, bad), 409, "Enable 2FA on your own account")

	locks, err := c.Locks(ctx)
	if err != nil || len(locks) != 1 || locks[0].Name != "192.0.2.7" || locks[0].Failed != 21 {
		t.Fatalf("locks %+v %v", locks, err)
	}
	if err := c.Unlock(ctx, locks[0]); err != nil {
		t.Fatal(err)
	}
	refusedWith(t, c.Unlock(ctx, locks[0]), 404, "Not found")

	if err := c.SaveTenant(ctx, Tenant{Name: "Acme", Slug: "acme", Kind: Datacenters}); err != nil {
		t.Fatal(err)
	}
	bob := memberOf(t, c, theTenant(ctx, t, c, "acme"), "bob@example.test", "role_tenant_admin")
	_, err = bob.SignInRules(ctx)
	refusedWith(t, err, 403, "")
	_, err = bob.Hardening(ctx, Audited{ID: id}, "", false)
	refusedWith(t, err, 403, "")
}
