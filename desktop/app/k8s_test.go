package app

import (
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// kubeWindow signs in to a new server and opens the page of Kubernetes.
func kubeWindow(t *testing.T) (*window, *servertest.Kube) {
	t.Helper()
	kube := servertest.NewKube(t)
	w := open(t, &keeper{})
	w.until("Connect to ProxCenter", true)
	w.fill("Server", servertest.Start(t).URL)
	w.click("Connect")
	w.until("Trust this certificate?", true)
	w.click("Trust it")
	w.until("Set up ProxCenter", true)
	w.fill("Setup token", servertest.SetupToken)
	w.fill("Name", "Ada")
	w.fill("Email", "ada@example.test")
	w.fill("Password", password)
	w.click("Create administrator")
	w.until("Guests running", true)
	w.click("Kubernetes")
	return w, kube
}

// tab chooses a tab. The sidebar has pages with the same names.
func (w *window) tab(name string) {
	w.t.Helper()
	a, ok := w.AccessByRole(ui.RoleTab, name)
	if !ok {
		w.t.Fatalf("there is no tab %q, it shows %q", name, w.Texts())
	}
	b := a.Bounds
	w.ClickAt(ui.Point{X: b.X + b.W/2, Y: b.Y + b.H/2})
}

// refill replaces what a field holds.
func (w *window) refill(field, text string) {
	w.t.Helper()
	w.click(field)
	w.Command("selectAll")
	w.Type(text)
}

// exactly waits for a text that is the whole of an element.
func (w *window) exactly(text string) {
	w.t.Helper()
	for end := time.Now().Add(20 * time.Second); !w.HasExactText(text); w.Frame() {
		if time.Now().After(end) {
			w.t.Fatalf("waited for %q, it shows %q", text, w.Texts())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// tracked fails on reads that never update.
func (w *window) tracked() {
	w.t.Helper()
	if u := w.Untracked(); len(u) > 0 {
		w.t.Errorf("untracked reads: %v", u)
	}
}

func TestKubeClusters(t *testing.T) {
	w, kube := kubeWindow(t)
	w.until("No Kubernetes clusters.", true)

	// A kubeconfig is tried before it is added.
	w.click("Add a cluster")
	w.fill("Name", "lab")
	w.fill("Text of the kubeconfig", "kind: Config")
	w.click("Try it")
	w.until("The kubeconfig has no context.", true)
	w.picture("k8s-add-refused")
	w.refill("Text of the kubeconfig", kube.Config())
	w.until("The kubeconfig has no context.", false)
	w.click("Try it")
	w.until("1 of 2 nodes are ready", true)
	w.picture("k8s-add")
	w.click("Add it")
	w.until("“lab” is added", true)
	w.until("Some nodes are down", true)
	w.picture("k8s-clusters")

	// With a token.
	w.click("Add a cluster")
	w.fill("Name", "second")
	w.click("Address and token")
	w.fill("Address", kube.URL)
	w.fill("Token", "test-token")
	w.click("Do not check the certificate of the cluster")
	w.click("Try it")
	w.until("1 of 2 nodes are ready", true)
	w.picture("k8s-token")
	w.click("Cancel")
	w.until("Add a Kubernetes cluster", false)

	w.click("lab")
	w.click("Check")
	w.until("lab: some nodes are down", true)
	w.click("Rename")
	w.refill("New name", "home")
	w.click("Save")
	w.until("It is called “home” now", true)
	w.exactly("home")

	// It goes only with its name typed.
	w.click("Remove")
	w.until("Remove the cluster “home”?", true)
	w.picture("k8s-remove")
	w.fill("Type its name to go on", "hom")
	w.click("Remove it")
	w.until("Remove the cluster “home”?", true)
	w.refill("Type its name to go on", "home")
	w.click("Remove it")
	w.until("“home” is removed", true)
	w.until("No Kubernetes clusters.", true)
	w.tracked()
}
