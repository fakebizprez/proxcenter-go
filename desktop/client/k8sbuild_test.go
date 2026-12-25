package client

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// workshop signs in to a server that can build clusters.
func workshop(t *testing.T) (*Client, *servertest.Workshop) {
	t.Helper()
	lab := servertest.NewWorkshop(t)
	c, ctx := trusted(t, lab.Server), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	return c, lab
}

func small() KubeLayout {
	return KubeLayout{Name: "shop", Connection: "lab", Storage: "fast", Images: "local", Snippets: "local", Bridge: "vmbr0", CIDR: "10.0.0.0/24", Gateway: "10.0.0.1",
		Machines: []MachinePlace{{Role: "server", Node: "a", Address: "10.0.0.11"}, {Role: "worker", Node: "b", Address: "10.0.0.12"}}}
}

// runOver waits for the end of a run.
func runOver(t *testing.T, c *Client, id string, err error) KubeRun {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(40 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		r, err := c.KubeRun(t.Context(), id, 0)
		if err != nil {
			t.Fatal(err)
		}
		if r.Status != "running" {
			return r
		}
	}
	t.Fatal("the run does not end")
	return KubeRun{}
}

func TestBuildKube(t *testing.T) {
	c, lab := workshop(t)
	ctx := t.Context()
	nodes, ssh, err := c.KubePlaces(ctx, "lab")
	if err != nil || !ssh || len(nodes) != 2 || !slices.Contains(nodes[0].Disks, "fast") || !slices.Contains(nodes[0].Snippets, "local") || !nodes[0].Online {
		t.Fatalf("places %+v %v %v", nodes, ssh, err)
	}
	all, stable, err := c.KubeVersions(ctx)
	if err != nil || stable != "v1.37.4+k3s1" || !slices.Contains(all, stable) {
		t.Fatalf("versions %v %s %v", all, stable, err)
	}

	for words, change := range map[string]func(*KubeLayout){
		"The name takes small letters":                       func(l *KubeLayout) { l.Name = "Shop!" },
		"Write the network as 10.0.0.0/24.":                  func(l *KubeLayout) { l.CIDR = "x" },
		"Take another address than 10.0.0.11.":               func(l *KubeLayout) { l.Machines[1].Address = "10.0.0.11" },
		"There must be 1, 3 or 5 servers":                    func(l *KubeLayout) { l.Machines[1].Role = "server" },
		"allow the first key of each machine":                func(l *KubeLayout) { l.Snippets = "" },
		"A storage does not take what is needed there: ":     func(l *KubeLayout) { l.Storage = "nowhere" },
		"This version of k3s was not found.":                 func(l *KubeLayout) { l.Version = "v1.1.1+k3s1" },
		"Connection not found: other.":                       func(l *KubeLayout) { l.Connection = "other" },
		"Give one public SSH key on each line":               func(l *KubeLayout) { l.Keys = "command=\"x\" ssh-ed25519 AAAA" },
		"The gateway must be an address of the network that": func(l *KubeLayout) { l.Gateway = "10.1.0.1" },
	} {
		l := small()
		change(&l)
		_, err := c.BuildKube(ctx, l)
		refused(t, err, words)
	}
	if calls := strings.Join(lab.PVE.Calls(), "\n"); strings.Contains(calls, "POST ") {
		t.Fatalf("a refused plan changed something: %s", calls)
	}

	// Someone who may only look sees the work, and starts none.
	run, err := c.BuildKube(ctx, small())
	if r := runOver(t, c, run, err); r.Status != "done" || r.Problem != "" || len(r.Steps) < 5 || r.Steps[0].Status != "done" || r.CanUndo || r.CanGoOn || r.CanStop {
		t.Fatalf("the build is %+v", r)
	}
	k, err := c.Kubes(ctx)
	if err != nil || len(k) != 1 || k[0].Source != "deployed" {
		t.Fatalf("clusters %+v %v", k, err)
	}
	id := k[0].ID
	if err := c.AddAccount(ctx, "Grace", "grace@example.test", password); err != nil {
		t.Fatal(err)
	}
	grace := trusted(t, lab.Server)
	if _, err := grace.SignIn(ctx, "grace@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	for what, start := range map[string]func(context.Context) (string, error){
		"build":   func(ctx context.Context) (string, error) { return grace.BuildKube(ctx, small()) },
		"upgrade": func(ctx context.Context) (string, error) { return grace.UpgradeKube(ctx, id, "v1.38.1+k3s1") },
		"add":     func(ctx context.Context) (string, error) { return grace.AddWorkers(ctx, id, MachineSize{}, nil) },
		"remove":  func(ctx context.Context) (string, error) { return grace.RemoveWorker(ctx, id, "shop-worker-1") },
		"copy":    func(ctx context.Context) (string, error) { return grace.CopyEtcd(ctx, id) },
		"install": func(ctx context.Context) (string, error) {
			return grace.InstallAddOn(ctx, id, "kyverno", map[string]any{"replicas": 1, "excluded": []string{}}, nil)
		},
		"velero": func(ctx context.Context) (string, error) { return grace.InstallVelero(ctx, id, "x") },
	} {
		var no *Error
		if _, err := start(ctx); !errors.As(err, &no) || no.Status != 403 && no.Status != 404 {
			t.Errorf("Grace may %s: %v", what, err)
		}
	}
	if _, err := grace.KubeRun(ctx, run, 0); err == nil {
		t.Error("Grace sees the run")
	}

	m, err := c.KubeMachines(ctx, id)
	if err != nil || !m.Built || !m.CanChange || len(m.All) != 2 || m.CIDR != "10.0.0.0/24" {
		t.Errorf("machines %+v %v", m, err)
	}
	_, err = c.AddWorkers(ctx, id, m.Size, []MachinePlace{{Node: "a", Address: "10.0.0.12"}})
	refused(t, err, "10.0.0.12")
	_, err = c.RemoveWorker(ctx, id, "shop-cp-1")
	refused(t, err, "This worker is not there any more.")
	_, err = c.UpgradeKube(ctx, id, "v1.36.7+k3s1")
	refused(t, err, "v1.37.4+k3s1 already")
	runs, err := c.KubeRuns(ctx, id)
	if err != nil || len(runs) != 1 || runs[0].ID != run || runs[0].Title != "Build the cluster shop" {
		t.Errorf("runs %+v %v", runs, err)
	}
}

func TestToConfirm(t *testing.T) {
	err := inWords(&Error{Status: 409, Message: "guests_unconfirmed", Body: []byte(`{"error":"guests_unconfirmed","guests":[{"node":"n2","pveNode":"b","vmid":102}]}`)})
	if all := ToConfirm(err); len(all) != 1 || all[0].Node != "n2" || all[0].Host != "b" || all[0].VMID != 102 {
		t.Errorf("to confirm: %+v", all)
	}
	refused(t, err, "Confirm which machines the nodes run on.")
	if ToConfirm(errors.New("x")) != nil {
		t.Error("another error has machines")
	}
}
