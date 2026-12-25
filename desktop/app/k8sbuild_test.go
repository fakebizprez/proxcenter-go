package app

import (
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// ends waits until the run that shows is over.
func (w *window) ends(state string) {
	w.t.Helper()
	w.until("You can close this.", true)
	for end := time.Now().Add(40 * time.Second); !w.HasText(state + ", began"); w.Frame() {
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
	w.fill("Network of the machines", "10.0.0.0/24")
	w.fill("Gateway", "10.0.0.1")
	w.fill("First address", "10.0.0.11")
	w.until("3 machines, from 10.0.0.11 to 10.0.0.13.", true)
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
	w.until("Upgrade", true)
	w.picture("k8s-work")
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
