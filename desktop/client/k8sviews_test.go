package client

import (
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// withAddOns is withKube for a cluster that ProxCenter made, with everything in it.
func withAddOns(t *testing.T) (*Client, *servertest.Kube, string) {
	t.Helper()
	kube := servertest.NewKube(t)
	kube.AddOns()
	s, db := servertest.StartDB(t)
	c, ctx := trusted(t, s), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	id, err := c.AddKube(ctx, "lab", kube.Config(), "lab", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := servertest.Made(ctx, db, id); err != nil {
		t.Fatal(err)
	}
	return c, kube, id
}

func TestKubeViews(t *testing.T) {
	c, kube, id := withAddOns(t)
	ctx := t.Context()

	releases, err := c.Releases(ctx, id)
	if err != nil || len(releases) != 1 || releases[0].Name != "cache" || releases[0].Revision != 2 || releases[0].Chart != "redis" || releases[0].Version != "1.5.0" || releases[0].Status != "deployed" || releases[0].Updated.IsZero() {
		t.Errorf("releases: %+v %v", releases, err)
	}
	history, err := c.ReleaseHistory(ctx, id, "shop", "cache")
	if err != nil || len(history) != 2 || history[0].Revision != 2 {
		t.Errorf("history: %+v %v", history, err)
	}
	detail, err := c.ReleaseRevision(ctx, id, "shop", "cache", 1)
	if err != nil || !strings.Contains(detail.Values, "replicas: 1") || !strings.Contains(detail.Computed, "port: 6379") || !strings.Contains(detail.Manifest, "cache-1") || !strings.Contains(detail.Notes, "6379") {
		t.Errorf("revision: %+v %v", detail, err)
	}
	if strings.Contains(detail.Values+detail.Computed, servertest.Password) {
		t.Error("the password of a release is shown")
	}
	_, err = c.ReleaseRevision(ctx, id, "shop", "cache", 9)
	refused(t, err, "")

	apps, err := c.Applications(ctx, id)
	at := slices.IndexFunc(apps, func(a Application) bool { return a.Name == "web" })
	if err != nil || at < 0 || apps[at].Health != "degraded" || apps[at].Ready != 1 || apps[at].Desired != 2 || apps[at].Instances[0].Workloads[0].Name != "web" {
		t.Errorf("applications: %+v %v", apps, err)
	}

	rows, tools, err := c.GitOps(ctx, id)
	if err != nil || tools != (Tools{Argo: true}) || len(rows) != 1 || rows[0].Name != "web-shop" || rows[0].Sync != "out_of_sync" || rows[0].Health != "degraded" || !slices.Contains(rows[0].Actions, "sync") {
		t.Fatalf("GitOps: %+v %+v %v", rows, tools, err)
	}
	kept, err := c.GitDetail(ctx, id, rows[0])
	if err != nil || len(kept.Resources) != 1 || kept.Resources[0].Kind != "Deployment" || len(kept.History) != 1 || kept.History[0].By != "grace" {
		t.Errorf("what it keeps: %+v %v", kept, err)
	}
	kube.Calls()
	if err := c.GitDo(ctx, id, rows[0], "sync"); err != nil || !slices.Contains(kube.Changes(), "PATCH "+servertest.Argo) {
		t.Errorf("sync: %v", err)
	}
	err = c.GitDo(ctx, id, rows[0], "resume")
	refused(t, err, "It is at work, or in a state where this does not fit.")

	flaws, found, err := c.Vulnerabilities(ctx, id)
	if err != nil || !found || len(flaws) != 1 || flaws[0].Critical != 1 || flaws[0].High != 1 || !strings.Contains(flaws[0].Image, "shop/web") {
		t.Fatalf("vulnerabilities: %+v %v %v", flaws, found, err)
	}
	known, err := c.ImageFlaws(ctx, id, flaws[0].Namespace, flaws[0].Name)
	if err != nil || len(known) != 2 || known[0].ID != "CVE-2026-3" || known[0].Severity != "CRITICAL" || known[1].Fixed != "3.1" {
		t.Errorf("of the image: %+v %v", known, err)
	}
}

func TestKubeUse(t *testing.T) {
	c, _, id := withAddOns(t)
	ctx := t.Context()

	nodes, err := c.NodesUse(ctx, id)
	if err != nil || len(nodes) != 1 || nodes[0].Name != "cp-1" || nodes[0].CPU != 3500 || nodes[0].CPUTotal != 4000 || nodes[0].Memory != 2<<30 {
		t.Errorf("nodes: %+v %v", nodes, err)
	}
	cpu, memory, err := c.BusiestPods(ctx, id)
	if err != nil || len(cpu) != 2 || cpu[0] != (PodUse{"shop", "web-2-a", 0.25}) || len(memory) != 1 || memory[0].Value != 128<<20 {
		t.Errorf("busiest: %+v %+v %v", cpu, memory, err)
	}
	use, err := c.UsageOf(ctx, KubeRef{Cluster: id, Kind: "pod", Namespace: "shop", Name: "web-2-a"}, "6h")
	if err != nil || len(use.CPU) != 2 || len(use.CPU[0].Points) < 10 || use.CPU[0].Points[1][0] == nil || len(use.Memory) != 1 {
		t.Errorf("a pod: %+v %v", use, err)
	}
	if use, err = c.UsageOf(ctx, KubeRef{Cluster: id, Kind: "deployment", Namespace: "shop", Name: "web"}, "1h"); err != nil || len(use.CPU) == 0 || len(use.Memory) == 0 {
		t.Errorf("a deployment: %+v %v", use, err)
	}

	// Another source of the numbers.
	now, have, err := c.MetricSource(ctx, id)
	if err != nil || now.Mode != "auto" || len(have) == 0 || have[0] != (KubeService{"monitoring", "prometheus", 9090}) {
		t.Errorf("source: %+v %+v %v", now, have, err)
	}
	named := Source{Mode: "service", Namespace: "monitoring", Name: "prometheus", Port: 9090}
	if n, err := c.TrySource(ctx, id, named); err != nil || n != 12 {
		t.Errorf("tried: %d %v", n, err)
	}
	_, err = c.TrySource(ctx, id, Source{Mode: "service", Namespace: "monitoring", Name: "gone", Port: 9090})
	refused(t, err, "")
	if err := c.SaveSource(ctx, id, named); err != nil {
		t.Error(err)
	}
	if now, _, err = c.MetricSource(ctx, id); err != nil || now.Mode != "service" || now.Name != "prometheus" {
		t.Errorf("source after: %+v %v", now, err)
	}
	refused(t, c.SaveSource(ctx, id, Source{Mode: "external", Address: "http://prometheus.example.test"}), "must start with https")
	refused(t, c.SaveSource(ctx, id, Source{Mode: "auto", Filter: "drop it"}), "The filter must look like")
	if err := c.SaveSource(ctx, id, Source{Mode: "external", Address: "https://prometheus.example.test", Token: "secret-token"}); err != nil {
		t.Error(err)
	}
	if now, _, err = c.MetricSource(ctx, id); err != nil || !now.HasToken || now.Token != "" {
		t.Errorf("the token comes back: %+v %v", now, err)
	}

	// Costs, and prices.
	costs, err := c.KubeCosts(ctx, id, "7d", "namespace")
	if err != nil || costs.Missing || len(costs.Rows) != 3 || costs.Pricing.Source != "default" || !slices.ContainsFunc(costs.Rows, func(r KubeCost) bool { return r.Name == "shop" && r.CPU == 4 && r.Use != nil && *r.Use == 0.45 }) ||
		!slices.ContainsFunc(costs.Rows, func(r KubeCost) bool { return r.Special == "idle" }) {
		t.Errorf("costs: %+v %v", costs, err)
	}
	if p, err := c.KubePrices(ctx, id); err != nil || p != nil {
		t.Errorf("prices: %+v %v", p, err)
	}
	prices := KubePrices{Currency: "CHF", CPU: 0.02, Memory: 0.003}
	if err := c.SetKubePrices(ctx, id, &prices); err != nil {
		t.Error(err)
	}
	if p, err := c.KubePrices(ctx, id); err != nil || p == nil || *p != prices {
		t.Errorf("prices: %+v %v", p, err)
	}
	if costs, err = c.KubeCosts(ctx, id, "7d", "namespace"); err != nil || costs.Pricing.Source != "proxcenter" || costs.Pricing.Currency != "CHF" {
		t.Errorf("costs with prices: %+v %v", costs.Pricing, err)
	}
	refused(t, c.SetKubePrices(ctx, id, &KubePrices{Currency: "XXX", CPU: 1}), "")
	if err := c.SetKubePrices(ctx, id, nil); err != nil {
		t.Error(err)
	}
}

// A cluster without add-ons is no error, except where nothing can be said.
func TestKubeWithoutAddOns(t *testing.T) {
	c, _, id := withKube(t)
	ctx := t.Context()
	if _, tools, err := c.GitOps(ctx, id); err != nil || tools != (Tools{}) {
		t.Errorf("GitOps: %+v %v", tools, err)
	}
	if _, found, err := c.Vulnerabilities(ctx, id); err != nil || found {
		t.Errorf("vulnerabilities: %v %v", found, err)
	}
	if costs, err := c.KubeCosts(ctx, id, "7d", "namespace"); err != nil || !costs.Missing {
		t.Errorf("costs: %+v %v", costs, err)
	}
	if v, err := c.Velero(ctx, id); err != nil || v.Present != "absent" {
		t.Errorf("Velero: %+v %v", v, err)
	}
	if v, err := c.Etcd(ctx, id); err != nil || v.Supported || v.Reason != "imported" {
		t.Errorf("etcd: %+v %v", v, err)
	}
	if p, err := c.KubePolicies(ctx, id); err != nil || p.Presence != "absent" || p.CanManage {
		t.Errorf("policies: %+v %v", p, err)
	}
	_, err := c.NodesUse(ctx, id)
	refused(t, err, "It needs the metrics server.")
	_, _, err = c.BusiestPods(ctx, id)
	refused(t, err, "No Prometheus was found")
	_, err = c.UsageOf(ctx, KubeRef{Cluster: id, Kind: "pod", Namespace: "shop", Name: "web-2-a"}, "1h")
	refused(t, err, "No Prometheus was found")
	refused(t, c.SavePolicies(ctx, id, map[string]PolicyRule{"disallow-latest": {Enabled: true, Mode: "Audit"}}, false), "")
	refused(t, c.BackUpKube(ctx, id, []string{"shop"}, 30), "")
}

func TestKubeRules(t *testing.T) {
	c, kube, id := withAddOns(t)
	ctx := t.Context()

	p, err := c.KubePolicies(ctx, id)
	if err != nil || p.Presence != "proxcenter" || !p.CanManage || p.Settings.Closed || len(p.Policies.External) != 1 || p.Counts["require-resources"] != 1 {
		t.Fatalf("policies: %+v %v", p, err)
	}
	rules := p.Settings.Rules
	rules["disallow-latest"] = PolicyRule{Enabled: true, Mode: "Enforce", Params: map[string]any{}, Excluded: []string{"kube-system"}}
	if err := c.SavePolicies(ctx, id, rules, false); err != nil {
		t.Error(err)
	}
	if p, err = c.KubePolicies(ctx, id); err != nil || p.Settings.Rules["disallow-latest"].Mode != "Enforce" || len(kube.Paths("validatingpolicies/pxc-")) != 1 {
		t.Errorf("policies after: %+v %v", p.Settings, err)
	}
	refused(t, c.SavePolicies(ctx, id, rules, true), "") // Kyverno runs only once
	rules["allowed-registries"] = PolicyRule{Enabled: true, Mode: "Audit", Params: map[string]any{"registries": []string{}}}
	refused(t, c.SavePolicies(ctx, id, rules, false), "")

	broken, err := c.Violations(ctx, id)
	if err != nil || len(broken) != 1 || broken[0].Rule != "require-resources" || broken[0].Name != "web-2-a" || broken[0].At.IsZero() {
		t.Errorf("violations: %+v %v", broken, err)
	}

	shop := func() NetSpace {
		t.Helper()
		all, err := c.NetSpaces(ctx, id)
		i := slices.IndexFunc(all, func(n NetSpace) bool { return n.Name == "shop" })
		if err != nil || i < 0 {
			t.Fatalf("namespaces: %+v %v", all, err)
		}
		return all[i]
	}
	if n := shop(); n.State != "partial" || !n.Editable || len(n.Policies) != 1 || n.Policies[0].Removable {
		t.Errorf("shop: %+v", n)
	}
	if err := c.AllowIn(ctx, id, "shop", "cidr", " 10.0.0.0/24 ", []PortRule{{"TCP", 443}}); err != nil {
		t.Error(err)
	}
	refused(t, c.AllowIn(ctx, id, "shop", "cidr", "10.0.0", nil), "")
	refused(t, c.AllowIn(ctx, id, "kube-system", "deny-all", "", nil), "")
	refused(t, c.AllowIn(ctx, id, "shop", "same-project", "", nil), "")
	n := shop()
	i := slices.IndexFunc(n.Policies, func(p NetPolicy) bool { return p.Removable })
	if n.State != "isolated" || i < 0 || n.Policies[i].Origin != "proxcenter" {
		t.Fatalf("shop after: %+v", n)
	}
	refused(t, c.DropRule(ctx, id, "shop", "by-hand"), "")
	if err := c.DropRule(ctx, id, "shop", n.Policies[i].Name); err != nil || len(shop().Policies) != 1 {
		t.Errorf("deleted: %v", err)
	}
}

func TestKubeBackups(t *testing.T) {
	c, kube, id := withAddOns(t)
	ctx := t.Context()

	v, err := c.Velero(ctx, id)
	if err != nil || v.Present != "proxcenter" || !v.Ready || v.Location == nil || v.Location.Phase != "Available" || len(v.Backups) != 2 || v.Backups[0].Name != "pxc-nightly-1" || v.Backups[0].Total != 40 || !v.CanManage || !v.CanRestore || !v.CanDelete ||
		len(v.Schedules) != 1 || v.Schedules[0].Hours != 720 || len(v.Restores) != 1 || v.Restores[0].Mapping["shop"] != "shop-copy" || !slices.Contains(v.Namespaces, "shop") {
		t.Fatalf("Velero: %+v %v", v, err)
	}
	if err := c.BackUpKube(ctx, id, []string{"shop"}, 7); err != nil || len(kube.Paths(servertest.VeleroAt+"backups/pxc-2")) != 1 {
		t.Errorf("a backup: %v %v", err, kube.Paths("backups/"))
	}
	refused(t, c.BackUpKube(ctx, id, []string{"nowhere"}, 7), "")
	refused(t, c.BackUpKube(ctx, id, []string{"shop"}, 400), "")

	if err := c.RestoreKubeBackup(ctx, id, "pxc-nightly-1", []string{"shop"}, map[string]string{"shop": "shop-again"}); err != nil || len(kube.Paths("restores/pxc-restore")) != 1 {
		t.Errorf("a restore: %v", err)
	}
	refused(t, c.RestoreKubeBackup(ctx, id, "by-hand", []string{"shop"}, nil), "")
	refused(t, c.RestoreKubeBackup(ctx, id, "pxc-nightly-1", []string{"default"}, nil), "")

	daily := VeleroSchedule{Name: "Shop daily", Cron: "0 5 * * *", Namespaces: []string{"shop"}}
	if err := c.SaveKubeSchedule(ctx, id, true, daily, 14); err != nil {
		t.Error(err)
	}
	refused(t, c.SaveKubeSchedule(ctx, id, true, daily, 14), "")
	daily.Name, daily.Paused = "pxc-shop-daily", true
	if err := c.SaveKubeSchedule(ctx, id, false, daily, 14); err != nil || !strings.Contains(kube.Object(servertest.VeleroAt+"schedules/pxc-shop-daily"), `"paused":true`) {
		t.Errorf("changed: %v %s", err, kube.Object(servertest.VeleroAt+"schedules/pxc-shop-daily"))
	}
	daily.Cron = "daily"
	refused(t, c.SaveKubeSchedule(ctx, id, false, daily, 14), "")
	if err := c.DeleteKubeSchedule(ctx, id, "pxc-shop-daily"); err != nil || kube.Object(servertest.VeleroAt+"schedules/pxc-shop-daily") != "" {
		t.Error(err)
	}
	if err := c.DeleteKubeBackup(ctx, id, "pxc-nightly-1"); err != nil || len(kube.Paths("deletebackuprequests/")) != 1 {
		t.Errorf("deleted: %v", err)
	}
	refused(t, c.DeleteKubeBackup(ctx, id, "gone"), "")

	copies, err := c.Etcd(ctx, id)
	if err != nil || !copies.Supported || len(copies.Snapshots) != 1 || copies.Snapshots[0].Node != "cp-1" || copies.Snapshots[0].Size != 12<<20 || !copies.Snapshots[0].Ready || copies.Settings != nil {
		t.Errorf("etcd: %+v %v", copies, err)
	}
}
