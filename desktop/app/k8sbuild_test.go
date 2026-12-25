package app

import (
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// ends waits until the run that shows is over. Large charts take Helm a while with
// the race detector.
func (w *window) ends(state string) {
	w.t.Helper()
	w.until("You can close this.", true)
	for end := time.Now().Add(3 * time.Minute); !w.HasText(state + ", began"); w.Frame() {
		if time.Now().After(end) || state == "Done" && w.HasText("Failed, began") {
			w.t.Fatalf("the work is not %q, it shows %q", state, w.Texts())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestKubeBuild(t *testing.T) {
	lab := servertest.NewWorkshop(t)
	w := kubeSigned(t, lab.URL)
	w.until("or let ProxCenter build one", true)
	w.click("Build a cluster")
	w.until("installs k3s on them", true)
	w.fill("Name", "shop")
	w.until("v1.37.4+k3s1", true)
	w.until("Network of the machines", true)
	w.fill("Network of the machines", "10.0.0.0/24")
	w.fill("Gateway", "10.0.0.1")
	w.fill("First address", "10.0.0.11")
	w.until("3 machines, from 10.0.0.11 to 10.0.0.13.", true)
	w.fill("Addresses for Services", "10.0.0.50-10.0.0.60")
	w.picture("k8s-build")
	w.click("Build it")
	w.ends("Done")
	w.picture("k8s-run")
	w.click("Close")
	w.exactly("shop")

	w.click("shop")
	w.click("Open")
	w.until("Workloads", true)
	w.click("Cluster")
	w.until("shop-worker-2", true)
	w.picture("k8s-machines")
	w.click("Add workers")
	w.until("in 10.0.0.0/24. The others follow it.", true)
	w.fill("First address", "10.0.0.14")
	w.until("a, b", true)
	w.picture("k8s-workers")
	w.click("Add them")
	w.ends("Done")
	w.click("Close")
	w.until("shop-worker-3", true)

	w.click("shop-worker-3")
	w.click("Remove the worker")
	w.until("Volumes that are only on this machine are lost.", true)
	w.picture("k8s-worker-gone")
	w.fill("Type its name to go on", "shop-worker-3")
	w.click("Remove it")
	w.ends("Done")
	w.click("Close")
	w.until("shop-worker-3", false)

	w.tab("Version")
	w.until("The cluster has v1.37.4+k3s1.", true)
	w.picture("k8s-version")
	w.click("Upgrade")
	w.until("Upgrade to v1.38.1+k3s1?", true)
	w.click("Go on")
	w.ends("Done")
	w.picture("k8s-upgraded")
	w.click("Close")
	w.until("and there is nothing newer", true)

	w.tab("Work")
	w.until("Upgrade to v1.38.1+k3s1", true)
	w.until("Install", true)
	w.picture("k8s-work")
}

// built builds a cluster with one machine and opens it.
func built(t *testing.T) (*window, *servertest.Workshop) {
	t.Helper()
	lab := servertest.NewWorkshop(t)
	w := kubeSigned(t, lab.URL)
	w.until("or let ProxCenter build one", true)
	run, err := w.app.client.BuildKube(t.Context(), client.KubeLayout{Name: "shop", Connection: "lab", Storage: "fast", Images: "local", Snippets: "local", Bridge: "vmbr0", CIDR: "10.0.0.0/24", Gateway: "10.0.0.1",
		Machines: []client.MachinePlace{{Role: "server", Node: "a", Address: "10.0.0.11"}}})
	if err != nil {
		t.Fatal(err)
	}
	w.over(run)
	w.click("Refresh")
	w.exactly("shop")
	w.click("shop")
	w.click("Open")
	w.until("Workloads", true)
	return w, lab
}

// over waits for the good end of a run that no dialog shows.
func (w *window) over(run string) {
	w.t.Helper()
	for end := time.Now().Add(40 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		r, err := w.app.client.KubeRun(w.t.Context(), run, 0)
		if err != nil || r.Status != "running" && r.Status != "done" || time.Now().After(end) {
			w.t.Fatalf("the run is %+v, %v", r, err)
		}
		if r.Status == "done" {
			return
		}
	}
}

func TestKubeCharts(t *testing.T) {
	w, lab := built(t)
	w.click("Applications")
	w.tab("Helm releases")
	w.until("Helm installed nothing here.", true)
	w.click("Install an application")
	w.until("asks Artifact Hub", true)
	w.fill("Name of the application", "shop")
	w.click("Find it")
	w.until("tests/shop", true)
	w.picture("k8s-charts")
	w.click("tests/shop")
	w.click("Look at it")
	w.until("Write only what differs", true)
	w.picture("k8s-chart")
	w.click("Values of the chart")
	w.holds("Values of the chart", "password: change-me")
	w.click("Your values")
	w.click("Values")
	w.Type("db:\n  password: " + servertest.Password)
	w.refill("Name", "web")
	w.refill("Namespace", "trade")
	w.click("Install it")
	w.ends("Done")
	if w.HasText(servertest.Password) {
		t.Error("the log shows a password")
	}
	w.click("Close")
	w.until("shop 1.0.0", true)

	w.click("web")
	w.click("Upgrade")
	w.until("Hidden secrets stay as they are.", true)
	w.holds("Values", "[redacted:")
	w.takes("Version", "2.0.0")
	w.until("Hidden secrets stay as they are.", true)
	w.picture("k8s-upgrade")
	w.click("Upgrade it")
	w.ends("Done")
	w.click("Close")
	w.until("shop 2.0.0", true)
	if o := lab.Kube.Object("/api/v1/namespaces/trade/secrets/web-db"); !strings.Contains(o, servertest.Password) && !strings.Contains(o, base64.StdEncoding.EncodeToString([]byte(servertest.Password))) {
		t.Errorf("the upgrade lost the password: %s", o)
	}

	w.click("Go back")
	w.until("Data that the application wrote since stays", true)
	w.until("1, shop 1.0.0", true)
	w.picture("k8s-rollback")
	w.click("Go back to it")
	w.ends("Done")
	w.click("Close")
	w.until("shop 1.0.0", true)

	w.click("Uninstall")
	w.fill("Type its name to go on", "web")
	w.click("Uninstall it")
	w.ends("Done")
	w.click("Close")
	w.until("Helm installed nothing here.", true)
	if o := lab.Kube.Object("/apis/apps/v1/namespaces/trade/deployments/web"); o != "" {
		t.Errorf("it is still there: %s", o)
	}
}

func TestKubeBuildForm(t *testing.T) {
	lab := servertest.NewWorkshop(t)
	w := kubeSigned(t, lab.URL)
	w.until("or let ProxCenter build one", true)
	w.click("Build a cluster")
	w.until("v1.37.4+k3s1", true)
	w.until("Give it a name", true)
	w.fill("Name", "shop")
	w.until("Write the network as", true)
	w.until("Network of the machines", true)
	w.fill("Network of the machines", "10.0.0.0/24")
	w.until("Give the first address", true)
	w.fill("First address", "10.0.0.254")
	w.until("Give the first address", true) // the other machines are not in the network
	w.refill("First address", "10.0.0.11")
	w.until("Give the gateway", true)
	w.fill("Gateway", "10.0.0.1")
	w.until("3 machines, from", true)
	w.takes("Servers", "3")
	w.until("Several servers need a shared address.", true)
	w.fill("Shared address of the servers", "10.0.0.12")
	w.until("5 machines, from", true)
	w.click("Build it")
	w.until("Take another address than 10.0.0.12.", true)
	if calls := strings.Join(lab.PVE.Calls(), "\n"); strings.Contains(calls, "POST ") {
		t.Errorf("a refused plan changed something: %s", calls)
	}
}

func TestKubeAddOns(t *testing.T) {
	w, lab := built(t)
	w.click("Cluster")
	w.tab("Add-ons")
	w.until("Not installed. ", true)
	w.picture("k8s-addons")

	w.click("Install Proxmox storage")
	w.until("It may only use these storages", true)
	w.until("Choose a storage.", true)
	w.choose("Storages for volumes", "fast")
	w.Key(0, ui.KeyEscape)
	w.picture("k8s-csi")
	w.click("Install it")
	w.ends("Done")
	w.click("Close")
	w.until("Installed, ", true)
	w.picture("k8s-installed")

	// k3s has a balancer of its own in this cluster.
	w.click("Install MetalLB")
	w.fill("Addresses to give", "10.0.0.50-10.0.0.60")
	w.refill("Network", "10.0.0.0/24")
	w.click("Install it")
	w.until("k3s runs a balancer of its own in this cluster.", true)
	w.click("Cancel")

	w.click("Install Kyverno")
	w.until("Namespaces it leaves alone", true)
	w.picture("k8s-kyverno")
	w.click("Install it")
	w.ends("Done")
	w.click("Close")

	w.click("Remove Proxmox storage")
	w.until("The user that ProxCenter made for the driver in Proxmox goes too.", true)
	w.fill("Type its name to go on", "Proxmox storage")
	w.click("Remove it")
	w.ends("Done")
	w.click("Close")
	w.until("Remove Proxmox storage?", false)
	if len(lab.PVE.Users) > 0 {
		t.Errorf("Proxmox still has %v", lab.PVE.Users)
	}
}

func TestKubeBuiltCopies(t *testing.T) {
	w, lab := built(t)
	bucket := k8stest.NewBucket(t)
	bucket.Register(t, lab.Kit, "far")
	const place = "/apis/velero.io/v1/namespaces/velero/backupstoragelocations/default"
	lab.Kube.Answer("GET "+place, func(w http.ResponseWriter, _ *http.Request) {
		o := lab.Kube.Object(place)
		if o == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, strings.TrimSuffix(o, "}")+`,"status":{"phase":"Available"}}`) // Velero writes that
	})
	w.click("Copies")
	w.until("Velero, which backs up applications, is not in this cluster.", true)
	w.click("Install Velero")
	w.until("Its keys go into the cluster", true)
	w.until("far", true)
	w.picture("k8s-velero")
	w.click("Use it")
	w.ends("Done")
	w.click("Close")
	w.until("Remove Velero", true)
	w.picture("k8s-velero-there")
	w.click("Remove Velero")
	w.until("The backups stay in the bucket.", true)
	w.fill("Type its name to go on", "Velero")
	w.click("Remove it")
	w.ends("Done")
	w.click("Close")
	w.until("Install Velero", true)

	w.tab("Database")
	w.until("No schedule is set here.", true)
	w.click("Schedule")
	w.until("The servers restart one after the other to take this.", true)
	w.takes("Backup target", "far")
	w.picture("k8s-etcd-schedule")
	w.click("Save")
	w.ends("Done")
	w.click("Close")
	w.click("Copy it now")
	w.ends("Done")
	w.click("Close")

	const kind = "/apis/k3s.cattle.io/v1/etcdsnapshotfiles/"
	file := func(name, where string) string {
		return `{"kind":"ETCDSnapshotFile","metadata":{"name":"` + name + `","creationTimestamp":"2026-12-20T01:00:00Z"},"spec":{"snapshotName":"` + name + `","nodeName":"shop-cp-1","location":"` + where + `"},"status":{"readyToUse":true,"creationTime":"2026-12-20T01:00:00Z"}}`
	}
	lab.Kube.Put(t, kind+"daily-1", file("daily-1", "file:///x"), kind+"daily-2", file("daily-2", "file:///x"))
	w.click("Refresh")
	w.until("daily-2", true)
	w.picture("k8s-etcd")
	w.click("daily-2")
	w.click("Delete the copy")
	w.fill("Type its name to go on", "daily-2")
	w.click("Delete it")
	w.ends("Done")
	w.click("Close")
	if all := lab.Machines.Heard(); all[len(all)-1] != "shop-cp-1 pxc-unsnapshot daily-2" {
		t.Errorf("the last command was %s", all[len(all)-1])
	}

	var ada string
	if err := lab.Kit.DB.QueryRow(t.Context(), `SELECT id FROM users WHERE email = 'ada@example.test'`).Scan(&ada); err != nil {
		t.Fatal(err)
	}
	factor := k8stest.Factor(t, lab.Kit, ada)
	w.click("daily-1")
	w.click("Restore")
	w.until("Everything that changed in the cluster since", true)
	w.fill("Type the name of the cluster", "shop")
	w.fill("Your password", "wrong")
	w.fill("Code of your second factor", factor()["totpCode"].(string))
	w.picture("k8s-restore")
	w.click("Restore it")
	w.until("The password or the code is wrong.", true)
	typed := factor()
	w.refill("Your password", typed["password"].(string))
	w.refill("Code of your second factor", typed["totpCode"].(string))
	w.click("Restore it")
	w.ends("Done")
	w.click("Close")
	if !strings.Contains(strings.Join(lab.Machines.Heard(), "\n"), "shop-cp-1 pxc-reset /var/lib/rancher/k3s/server/db/snapshots/daily-1") {
		t.Error("the database was not restored")
	}
}

func TestKubeStops(t *testing.T) {
	lab := servertest.NewWorkshop(t)
	w := kubeSigned(t, lab.URL)
	w.until("or let ProxCenter build one", true)
	lab.Machines.Fail("pxc-start", "k3s is not well")
	run, err := w.app.client.BuildKube(t.Context(), client.KubeLayout{Name: "shop", Connection: "lab", Storage: "fast", Images: "local", Snippets: "local", Bridge: "vmbr0", CIDR: "10.0.0.0/24", Gateway: "10.0.0.1",
		Machines: []client.MachinePlace{{Role: "server", Node: "a", Address: "10.0.0.11"}}})
	if err != nil {
		t.Fatal(err)
	}
	w.click("Work on clusters")
	w.until("Build the cluster shop", true)
	w.click("Build the cluster shop")
	w.click("Details")
	w.ends("Failed")
	w.until("shop-cp-1: it could not start k3s: k3s is not well", true)
	w.picture("k8s-run-failed")
	w.click("Undo")
	w.until("new machines with their disks", true)
	w.click("Go on")
	w.ends("Undone")
	w.picture("k8s-run-undone")
	if calls := strings.Join(lab.PVE.Calls(), "\n"); !strings.Contains(calls, "DELETE /nodes/a/qemu/100") {
		t.Errorf("run %s left its machine: %s", run, calls)
	}
}

func TestKubeFleet(t *testing.T) {
	w, kube, _ := kubeOpen(t)
	w.click("Problems")
	w.until("Problems in all clusters", true)
	w.until("The node is down", true)
	w.picture("k8s-fleet")
	w.click("The node is down")
	w.click("Open")
	w.until("worker-1", true)
	w.picture("k8s-fleet-object")
	w.click("Back")
	w.click("Back")
	w.click("Clusters")
	w.until("Remarks", true)
	w.picture("k8s-fleet-clusters")
	w.click("Search")
	w.fill("Name", "web")
	w.click("Find it")
	w.until("deployment", true)
	w.picture("k8s-fleet-search")
	if all := kube.Changes(); len(all) > 0 {
		t.Errorf("looking changed something: %v", all)
	}
}

func TestKubeBuiltGoes(t *testing.T) {
	w, lab := built(t)
	w.click("Back")
	w.exactly("shop")
	w.click("shop")
	w.click("Remove")
	w.until("ProxCenter forgets the key it signs in to them with.", true)
	w.click("Destroy its machines too")
	w.until("Everything in the cluster is lost for good", true)
	w.picture("k8s-remove-built")
	w.click("Remove it") // nothing is typed
	w.Advance(time.Second)
	if strings.Contains(strings.Join(lab.PVE.Calls(), "\n"), "DELETE /nodes") {
		t.Fatal("a machine went without its name")
	}
	w.fill("Type its name to go on", "shop")
	w.click("Remove it")
	w.until("“shop” is removed", true)
	if !strings.Contains(strings.Join(lab.PVE.Calls(), "\n"), "DELETE /nodes/a/qemu/100") {
		t.Errorf("its machine is still there: %v", lab.PVE.Calls())
	}
}
