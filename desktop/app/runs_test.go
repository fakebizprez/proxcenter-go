package app

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness"
)

func TestUpdatesPage(t *testing.T) {
	w, c, pve, cluster := ada(t)
	ctx := t.Context()
	pve.Room()
	pve.Answer("GET /cluster/status", []any{
		map[string]any{"type": "cluster", "quorate": 1, "nodes": 2}, map[string]any{"type": "node", "name": "pve1", "online": 1}, map[string]any{"type": "node", "name": "pve2", "online": 1},
	})
	pve.Answer("GET /cluster/config/qdevice", map[string]any{})
	pve.Answer("GET /nodes/pve1/version", map[string]any{"version": "9.1.1"})
	pve.Answer("GET /nodes/pve2/version", map[string]any{"version": "9.1.1"})
	pve.Answer("GET /nodes/pve1/apt/update", []any{map[string]any{"Package": "curl", "OldVersion": "1", "Version": "2"}})
	pve.Answer("GET /nodes/pve2/apt/update", []any{map[string]any{"Package": "pve-manager", "OldVersion": "9.1.1", "Version": "10.0.1"}})
	for _, node := range []string{"pve1", "pve2"} {
		pve.Answer("GET /nodes/"+node+"/ceph/osd", harness.PVERefusal{Status: 500, Message: "binary not installed: /usr/bin/ceph-mon"})
	}
	pve.Answer("GET /nodes/pve1/qemu/100/migrate", map[string]any{"running": 1, "local_resources": []any{"hostpci0"}, "local_disks": []any{}})

	w.click("Updates")
	w.until("Nothing was updated from here yet.", true)
	w.click("Update nodes")
	w.until("1 update waits. 1 guest runs there. It cannot be reached over SSH.", true)
	w.until("It would go to Proxmox VE 10.0.1", true)
	w.until("web (100) cannot leave. It uses devices of its node: hostpci0.", true)
	w.until("The cluster may be without its majority", true)
	w.click("pve1")
	w.click("Shut down guests that cannot leave, and start them again afterwards")
	w.picture("updates-new")
	w.click("Start")
	w.until("Those that cannot are shut down", true)
	w.click("Go on")
	// The stand-in has no SSH, so the run stops at its checks.
	w.until("Node pve1 cannot be reached over SSH", true)
	w.until("is being checked", true)
	w.picture("updates-failed")
	runs, err := c.NodeRuns(ctx)
	if err != nil || len(runs) != 1 || runs[0].Status != "failed" || runs[0].Nodes[0].Name != "pve1" {
		t.Fatalf("the runs %+v %v", runs, err)
	}
	w.exactly("stopped") // the log says it a moment before
	w.click("Close as it is")
	w.until("The run left nothing behind.", true)
	w.click("Go on")
	w.until("The run is closed", true)
	w.click("Back")
	w.until("ended", true)
	w.picture("updates")

	w.click("Empty a node")
	w.until("pve2", true)
	w.click("pve1")
	w.click("pve2") // one at a time
	w.click("Start")
	w.until("Empty a node: pve2?", true)
	w.click("Cancel")
	if i := slices.IndexFunc(pve.Calls(), func(call string) bool { return strings.HasPrefix(call, "POST") && strings.Contains(call, "migrate") }); i >= 0 {
		t.Error("a guest moved before anything was checked")
	}
	if _, err := c.StartRun(ctx, client.NewRun{Cluster: cluster, Kind: client.UpdateNodes, Ask: "first"}); err == nil {
		t.Error("a run without nodes begins")
	}
}

func TestUpdateOfABackupServer(t *testing.T) {
	w, c, _, _ := ada(t)
	id, err := client.Send[struct {
		Data struct{ ID string }
	}](t.Context(), c, "POST", "/api/v1/connections", servertest.NewBackup(t).Connection())
	if err != nil {
		t.Fatal(err)
	}
	w.click("Updates")
	w.until("Update a backup server", true)
	w.click("Update a backup server")
	w.choose("Backup server", "vault")
	w.until("1 update waits.", true)
	w.until("The run waits for: backup vm/100.", true)
	// The stand-in has no SSH, so no run can begin.
	w.until("The server cannot be reached over SSH: SSH not enabled for this connection.", true)
	w.picture("updates-server")
	run, err := c.StartRun(t.Context(), client.NewRun{Cluster: id.Data.ID, Kind: client.UpdateServer})
	if err != nil {
		t.Fatal(err)
	}
	w.click("Back")
	w.until("vault", true)
	w.until("stopped", true)
	if err := c.EndRun(t.Context(), run, false); err != nil {
		t.Error(err)
	}
	w.click("Refresh")
	w.until("ended", true)
}

func TestLeftBehind(t *testing.T) {
	var r client.NodeRun
	if err := json.Unmarshal([]byte(`{"nodes":[{"name":"pve1","state":"done","maintenance":true},{"name":"pve2","state":"updating","maintenance":true,"noout":"pve2","off":[{"vmid":"1"}],"moved":[{"vmid":"2"},{"vmid":"3"}]}]}`), &r); err != nil {
		t.Fatal(err)
	}
	if got := left(r); got != "pve2 stays in maintenance. Ceph keeps noout for pve2. Guests stay off: 1. Guests stay on other nodes: 2." {
		t.Error(got)
	}
}
