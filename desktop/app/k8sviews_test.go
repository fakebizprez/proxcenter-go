package app

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// kubeFull opens a cluster that ProxCenter made, with everything in it.
func kubeFull(t *testing.T) (*window, *servertest.Kube, string) {
	t.Helper()
	server, db := servertest.StartDB(t)
	w, kube := kubeOn(t, server.URL)
	kube.AddOns()
	id := w.opens(kube)
	if err := servertest.Made(t.Context(), db, id); err != nil {
		t.Fatal(err)
	}
	return w, kube, id
}

func TestKubeApplications(t *testing.T) {
	w, kube, _ := kubeFull(t)
	w.click("Applications")
	w.until("Partly down", true)
	w.picture("k8s-applications")
	w.click("web")
	w.click("Details")
	w.until("Choose one to see more of it.", true)
	w.picture("k8s-application")
	w.click("Close")
	w.until("Choose one to see more of it.", false)

	w.tab("GitOps")
	w.until("web-shop", true)
	w.click("web-shop")
	w.picture("k8s-gitops")
	w.click("Details")
	w.until("grace", true)
	w.picture("k8s-gitops-detail")
	w.click("Close")
	w.until("grace", false)
	kube.Changes()
	w.click("Sync now")
	w.until("Bring “web-shop” up to date?", true)
	w.click("Go on")
	w.until("“web-shop” is brought up to date", true)
	w.sent(kube, "PATCH "+servertest.Argo)

	w.tab("Helm releases")
	w.until("redis 1.5.0", true)
	w.picture("k8s-helm")
	w.click("cache")
	w.click("Details")
	w.until("Upgrade complete", true)
	w.holds("Text of the release", "replicas: 3")
	w.picture("k8s-release")
	if a, _ := w.AccessByRole(ui.RoleTextField, "Text of the release"); strings.Contains(a.Value, servertest.Password) {
		t.Error("the password of a release is shown")
	}
	w.click("What it made")
	w.holds("Text of the release", "cache-2")
	w.click("Close")
	w.until("Upgrade complete", false)
	w.tracked()
}

func TestKubeUse(t *testing.T) {
	w, _, _ := kubeFull(t)
	w.click("Use and costs")
	w.until("3.5 of 4 processors", true)
	w.until("web-2-a", true)
	w.picture("k8s-use")
	w.click("Source of the numbers")
	w.until("Prometheus measures what pods use over time.", true)
	w.until("Another address", true)
	w.click("Another address")
	w.fill("Address", "http://prometheus.example.test")
	w.click("Try it")
	w.until("The address must start with https.", true)
	w.picture("k8s-source")
	w.click("Look for one")
	w.click("Try it")
	w.until("It works. It measures 12 containers.", true)
	w.click("Cancel")
	w.until("It works.", false)

	w.tab("Costs")
	w.until("These are built-in prices", true)
	w.until("Reserved by nothing", true)
	w.picture("k8s-costs")
	w.click("Prices")
	w.until("One processor for an hour", true)
	w.fill("One processor for an hour", "0,02")
	w.fill("A gigabyte of memory for an hour", "0.003")
	w.picture("k8s-prices")
	w.click("Save")
	w.until("The prices are those set here.", true)

	w.click("Objects")
	w.click("Pods")
	w.until("web-2-a", true)
	w.click("web-2-a")
	w.click("Details")
	w.tab("Use")
	w.until("Processors", true)
	w.until("proxy", true)
	w.picture("k8s-history")
	w.tracked()
}

func TestKubeSafety(t *testing.T) {
	w, kube, id := kubeFull(t)
	w.click("Safety")
	w.until("signed-images", true)
	w.picture("k8s-rules")
	w.click("Images name their version")
	w.click("Change the rule")
	w.click("Refuse")
	w.until("The cluster then refuses what breaks this rule.", true)
	w.picture("k8s-rule")
	w.click("Save")
	w.until("The rule is saved", true)
	w.until("Refuses", true)
	if p, err := w.app.client.KubePolicies(t.Context(), id); err != nil || p.Settings.Rules["disallow-latest"].Mode != "Enforce" || len(kube.Paths("validatingpolicies/pxc-")) != 1 {
		t.Errorf("the rules are %+v %v", p.Settings, err)
	}
	w.click("Only images from known registries")
	w.click("Change the rule")
	w.click("Only report")
	w.fill("Registries", "registry.example.test, docker.io/library")
	w.picture("k8s-registries-rule")
	w.click("Save")
	// The word for this state is also a page in the sidebar, so ask the server.
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		w.Frame()
		p, err := w.app.client.KubePolicies(t.Context(), id)
		if err == nil && p.Settings.Rules["allowed-registries"].Enabled {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the rules are %+v %v", p.Settings, err)
		}
	}
	// One Kyverno is not enough to refuse what it cannot check.
	w.click("Refuse what cannot be checked")
	w.until("nobody can start or change anything", true)
	w.picture("k8s-closed")
	w.click("Go on")
	w.until("Kyverno must run three times", true)
	if p, err := w.app.client.KubePolicies(t.Context(), id); err != nil || p.Settings.Closed {
		t.Errorf("it refuses what it cannot check: %+v %v", p.Settings, err)
	}

	w.tab("Broken rules")
	w.until("does not say what it needs", true)
	w.picture("k8s-violations")

	w.tab("Network rules")
	w.until("Partly limited", true)
	w.click("shop")
	w.until("Rules of “shop”", true)
	w.picture("k8s-network")
	w.click("Add a rule")
	w.click("A network")
	w.fill("Network", "10.0.0.0/24")
	w.fill("Ports", "443, 53/udp")
	w.picture("k8s-network-add")
	w.click("Add it")
	w.until("Only what is allowed", true)
	all, err := w.app.client.NetSpaces(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	name := ""
	for _, n := range all {
		for _, p := range n.Policies {
			if p.Removable {
				name = p.Name
			}
		}
	}
	w.until(name, true)
	w.click("by-hand")
	w.click("Delete the rule")
	w.Advance(time.Second)
	if w.HasText("Delete the rule “") {
		t.Error("it offers to delete the rule of someone else")
	}
	w.click(name)
	w.click("Delete the rule")
	w.until("What it lets in no longer gets in.", true)
	w.click("Go on")
	w.until("Partly limited", true)
	if kube.Object("/apis/networking.k8s.io/v1/namespaces/shop/networkpolicies/"+name) != "" {
		t.Error("the rule is still there")
	}

	w.tab("Vulnerabilities")
	w.until("shop/web:2", true)
	w.picture("k8s-vulnerabilities")
	w.click("registry.example.test/shop/web:2")
	w.click("Details")
	w.until("A redirect leaks the password", true)
	w.picture("k8s-image")
	w.click("Close")
	w.until("A redirect leaks the password", false)
	w.tracked()
}

func TestKubeCopies(t *testing.T) {
	w, kube, _ := kubeFull(t)
	w.click("Copies")
	w.until("pxc-nightly-1", true)
	w.picture("k8s-backups")
	w.click("Back up now")
	w.until("Days to keep it", true)
	w.click("Choose some")
	w.click("shop")
	w.Key(0, ui.KeyEscape)
	w.picture("k8s-backup")
	w.click("Start")
	w.until("The backup has started", true)
	if len(kube.Paths(servertest.VeleroAt+"backups/pxc-2")) != 1 {
		t.Errorf("the backups are %q", kube.Paths("backups/"))
	}

	w.click("pxc-nightly-1")
	w.click("Restore")
	w.until("Only what is missing comes back", true)
	w.fill("Into another namespace", "shop-again")
	w.fill("Type the name of the backup to go on", "pxc-nightly")
	w.click("Restore it")
	w.Advance(time.Second)
	if len(kube.Paths("restores/pxc-restore")) > 0 {
		t.Error("it restores without the whole name")
	}
	w.refill("Type the name of the backup to go on", "pxc-nightly-1")
	w.picture("k8s-restore")
	w.click("Restore it")
	w.until("The restore has started", true)
	made := kube.Paths("restores/pxc-restore")
	if len(made) != 1 || !strings.Contains(kube.Object(made[0]), `"shop":"shop-again"`) {
		t.Errorf("restored %q", made)
	}

	w.click("Delete the backup")
	w.until("What it holds is gone for good", true)
	w.fill("Type its name to go on", "pxc-nightly-1")
	w.picture("k8s-backup-delete")
	w.click("Delete it")
	w.until("“pxc-nightly-1” will be deleted", true)

	w.click("Schedules")
	w.until("Every night at 3:00", true)
	w.picture("k8s-schedules")
	w.click("New schedule")
	w.fill("Name", "Shop hourly")
	w.click("Choose some")
	w.click("shop")
	w.Key(0, ui.KeyEscape)
	w.picture("k8s-schedule")
	w.click("Save")
	w.until("pxc-shop-hourly", true)
	w.click("pxc-shop-hourly")
	w.click("Pause")
	w.until("“pxc-shop-hourly” is paused", true)
	w.click("Delete the schedule")
	w.until("Those it made stay", true)
	w.click("Go on")
	w.until("“pxc-shop-hourly” is deleted", true)
	if all := kube.Paths(servertest.VeleroAt + "schedules/"); !slices.Equal(all, []string{servertest.VeleroAt + "schedules/pxc-nightly"}) {
		t.Errorf("the schedules are %q", all)
	}

	w.click("Restores")
	w.until("shop as shop-copy", true)
	w.picture("k8s-restores")
	w.tab("Database")
	w.until("etcd-snapshot-cp-1-1780", true)
	w.picture("k8s-etcd")
	w.tracked()
}

// A cluster without add-ons says so, and offers nothing that cannot work.
func TestKubeBare(t *testing.T) {
	w, _, _ := kubeOpen(t)
	for _, v := range []struct{ group, tab, shows string }{
		{"Applications", "GitOps", "Neither Argo CD nor Flux"}, {"", "Helm releases", "Helm installed nothing here."},
		{"Use and costs", "Use now", "It needs the metrics server."}, {"", "Costs", "OpenCost, which works out the costs, is not"},
		{"Safety", "Rules", "Kyverno, which checks these rules, is not"}, {"", "Vulnerabilities", "Nothing looks for them"},
		{"Copies", "Application backups", "Velero, which backs up applications, is not"}, {"", "Database", "ProxCenter did not make this cluster"},
	} {
		if v.group != "" {
			w.click(v.group)
		}
		w.tab(v.tab)
		w.until(v.shows, true)
	}
	w.picture("k8s-bare")
	w.tracked()
}
