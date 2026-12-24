package harness

import (
	"strings"
	"testing"
)

// Some steps of the cluster scenarios differ from Node on purpose in the whole
// answer and in the calls to Proxmox, which the comparison then does not look
// at. This checks what Go does there: it refuses, and sends no change.
func TestClusterWhereNodeDiffers(t *testing.T) {
	t.Parallel()
	s := NewLab(t).Start(t, "go", goServer)
	do := func(step Step, says string) obj {
		t.Helper()
		got := s.Run(t, step)
		if got["status"] != step.Status || !strings.Contains(encode(got["body"]), says) {
			t.Errorf("%s: status %v, want %d with %s: %s", step.Name, got["status"], step.Status, says, encode(got["body"]))
		}
		return got
	}
	refused := func(step Step, says string) {
		t.Helper()
		for _, call := range do(step, says)["proxmox"].(list) {
			if call.(obj)["method"] != "GET" {
				t.Errorf("%s: Proxmox got %s", step.Name, encode(call))
			}
		}
	}
	for _, step := range clStage("acme", "viewer", "keeper", "msp") {
		do(step, "")
	}
	clAll(clJobSetup, clAnswers("GET /cluster/backup/mine", obj{"id": "mine", "vmid": "200", "storage": "local"}, "PUT /cluster/backup/mine", nil))(t, s)

	some := func(more obj) obj {
		o := obj{"storage": "local", "selectionMode": "include", "vmids": list{"100"}}
		for k, v := range more {
			o[k] = v
		}
		return o
	}
	refused(clAddJob("a list as the storage for fleecing", "keeper", some(obj{"fleecing": true, "fleecingStorage": list{"local-lvm"}}), 403), "backup.job.create")
	refused(clAddJob("a number for the guests", "keeper", some(obj{"vmids": 100}), 403), "one by one")
	refused(clChangeJob("keep the guests with a number", "keeper", "mine", obj{"selectionMode": "include", "vmids": 100}, 403), "one by one")
	refused(clChangeJob("a list as the storage", "keeper", "mine", obj{"storage": list{"pbs"}}, 403), "backup.job.edit")

	pool := func(field string, value any) obj {
		return obj{"storage": "local-lvm", "selectionMode": "pool", "pool": "apps", "fleecing": true, field: value}
	}
	refused(clAddJob("a list of storages for a tenant", "acme", pool("storage", list{"nvme"}), 403), "nvme")
	refused(clAddJob("a list of nodes for a tenant", "acme", pool("node", list{"pve9"}), 403), "pve9")
	refused(clAddJob("a list of storages for fleecing for a tenant", "acme", pool("fleecingStorage", list{"nvme"}), 403), "nvme")
	refused(clChangeJob("change to a list of storages for a tenant", "acme", "acme", obj{"storage": list{"nvme"}}, 403), "nvme")

	const ha = clConn + "/ha"
	refused(tnSend("protect a wrong id", "admin", "POST", ha+"/web", obj{"state": "started"}, 400), "Invalid HA service id")
	refused(tnSend("release a wrong id", "admin", "DELETE", ha+"/web", nil, 400), "Invalid HA service id")
	refused(tnSend("protect while Proxmox does not say what is there", "admin", "POST", ha+"/vm:100", obj{"state": "started"}, 500).
		tnBefore(clRefuse("GET /cluster/ha/resources/vm:100", 500, "got timeout")), "got timeout")
	refused(tnSend("save for an unknown connection", "admin", "PUT", clUnknown+"/ha/auto-ha", obj{"enabled": true}, 404), "Connection not found")
	refused(tnSend("save for a connection of another tenant", "msp", "PUT", ha+"/auto-ha", obj{"enabled": true}, 404), "Connection not found")
	var saved int
	if err := s.DB.QueryRow(t.Context(), `SELECT count(*) FROM settings WHERE key LIKE 'auto_ha:%'`).Scan(&saved); err != nil || saved != 0 {
		t.Errorf("%d settings were saved, %v", saved, err)
	}

	clAnswers("GET /cluster/status", list{obj{"type": "cluster", "name": "lab"}, node("pve1", 1, 1)}, "GET /cluster/config/join", obj{"fingerprint": "FF:00"}, "GET /cluster/metrics/server/otel", obj{"otel-headers": "Authorization=hush"})(t, s)
	do(tnGet("join details", "admin", clConn+"/cluster/config", 200), "FF:00")
	if got := encode(do(tnGet("join details for someone who may only look", "viewer", clConn+"/cluster/config", 200), `"joinInfo":null`)); strings.Contains(got, "config/join") {
		t.Error("the join details were read for someone who may not have them")
	}
	shown := encode(do(tnGet("a metric server", "admin", clConn+"/cluster/metrics/server/otel", 200), "hush")["database"])
	if !strings.Contains(shown, `"action":"read"`) || strings.Contains(shown, "hush") {
		t.Errorf("the log of a read metric server: %s", shown)
	}
	sent := encode(do(tnSend("change a metric server", "admin", "PUT", clConn+"/cluster/metrics/server/otel", obj{"otel-headers": "Authorization=hush"}, 200).
		tnBefore(clAnswers("PUT /cluster/metrics/server/otel", nil)), "success")["database"])
	if !strings.Contains(sent, `"action":"update"`) || strings.Contains(sent, "hush") {
		t.Errorf("the log of a changed metric server: %s", sent)
	}
}
