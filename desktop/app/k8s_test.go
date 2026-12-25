package app

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// kubeWindow signs in to a new server and opens the page of Kubernetes.
func kubeWindow(t *testing.T) (*window, *servertest.Kube) {
	t.Helper()
	return kubeOn(t, servertest.Start(t).URL)
}

func kubeOn(t *testing.T, server string) (*window, *servertest.Kube) {
	t.Helper()
	return kubeSigned(t, server), servertest.NewKube(t)
}

// kubeSigned makes the first user of a server and opens the page of Kubernetes.
func kubeSigned(t *testing.T, server string) *window {
	t.Helper()
	w := open(t, &keeper{})
	w.until("Connect to ProxCenter", true)
	w.fill("Server", server)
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
	w.click("Kubernetes clusters")
	return w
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

// holds waits until an editor holds a text.
func (w *window) holds(name, text string) {
	w.t.Helper()
	for end := time.Now().Add(20 * time.Second); ; w.Frame() {
		a, _ := w.AccessByRole(ui.RoleTextField, name)
		if strings.Contains(a.Value, text) {
			return
		}
		if time.Now().After(end) {
			w.t.Fatalf("%s holds %q and not %q", name, a.Value, text)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// terminal returns the terminal that opens.
func (w *window) terminal() io.ReadWriteCloser {
	w.t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); w.Frame() {
		select {
		case shell := <-w.shell:
			return shell
		case <-time.After(5 * time.Millisecond):
		}
	}
	w.t.Fatalf("no terminal opened, it shows %q", w.Texts())
	return nil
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

// kubeOpen adds the stand-in cluster and opens it.
func kubeOpen(t *testing.T) (*window, *servertest.Kube, string) {
	t.Helper()
	w, kube := kubeWindow(t)
	return w, kube, w.opens(kube)
}

// opens adds a cluster and shows it.
func (w *window) opens(kube *servertest.Kube) string {
	t := w.t
	t.Helper()
	w.until("No Kubernetes clusters.", true)
	id, err := w.app.client.AddKube(t.Context(), "lab", kube.Config(), "lab", false)
	if err != nil {
		t.Fatal(err)
	}
	w.click("Refresh")
	w.exactly("lab")
	w.click("lab")
	w.click("Open")
	w.until("Workloads", true)
	return id
}

// sent fails unless one of the changes the cluster got is the call.
func (w *window) sent(kube *servertest.Kube, call string) {
	w.t.Helper()
	if all := kube.Changes(); !slices.Contains(all, call) {
		w.t.Errorf("the cluster got %q, not %q", all, call)
	}
}

func TestKubeObjects(t *testing.T) {
	w, kube, _ := kubeOpen(t)
	const web = "/apis/apps/v1/namespaces/shop/deployments/web"
	w.until("1/2", true)
	w.picture("k8s-workloads")

	w.click("web")
	kube.Changes()
	w.click("Restart")
	w.until("Every pod is replaced", true)
	w.click("Cancel")
	w.Advance(time.Second)
	if all := kube.Changes(); len(all) > 0 {
		t.Errorf("a cancelled question sent %q", all)
	}
	w.click("Restart")
	w.click("Go on")
	w.until("“web” restarts", true)
	w.sent(kube, "PATCH "+web)
	w.click("Scale")
	w.refill("How many pods", "0")
	w.until("it stops working", true)
	w.picture("k8s-scale")
	w.refill("How many pods", "3")
	w.click("Set it")
	w.until("“web” gets 3 pods", true)
	w.sent(kube, "PATCH "+web+"/scale")

	// One object.
	w.click("Details")
	w.until("Minimum replicas unavailable", false)
	w.until("CrashLoopBackOff", true)
	w.picture("k8s-deployment")
	w.click("Earlier versions")
	w.until("shop/web:1", true)
	w.picture("k8s-versions")
	w.click("shop/web:1")
	w.click("Go back to it")
	w.until("Go back to version 1?", true)
	w.click("Go on")
	w.until("goes back to version 1", true)
	w.sent(kube, "PATCH "+web)
	w.click("About")
	w.until("web-2-b", true)
	w.click("web-2-b")
	w.until("envoy:1", true)
	w.picture("k8s-pod")
	w.click("Back")
	w.exactly("Earlier versions")
	w.click("Back")
	w.until("Workloads", true)

	// Pods.
	w.click("Pods")
	w.until("web-2-a", true)
	w.picture("k8s-pods")
	w.fill("Search these", "cp-1 running")
	w.until("web-2-b", false)
	w.click("web-2-a")
	w.click("Log")
	w.holds("Log", "GET /cart 200")
	w.picture("k8s-log")
	w.click("Before the last restart")
	w.holds("Log", "out of memory")
	w.click("Terminal")
	shell, got := w.terminal(), make([]byte, 10)
	if n, err := shell.Read(got); err != nil || string(got[:n]) != "$ " {
		t.Errorf("the terminal says %q %v", got[:n], err)
	}
	_ = shell.Close()
	w.click("Back")
	w.until("Search these", true)
	w.refill("Search these", "web-2-b")
	w.until("CrashLoopBackOff", true)
	w.click("CrashLoopBackOff")
	w.click("Terminal")
	w.until("Open a terminal in “web-2-b”", true)
	w.picture("k8s-container")
	w.click("Open it")
	w.until("web-2-b: The container is not running.", true)
	kube.Changes()
	w.click("Delete the pod")
	w.until("Delete the pod “web-2-b”?", true)
	w.picture("k8s-pod-delete")
	w.click("Go on")
	w.until("“web-2-b” is deleted", true)
	w.sent(kube, "DELETE /api/v1/namespaces/shop/pods/web-2-b")

	for _, v := range []struct{ tab, shows, picture string }{{"Services and ingress", "10.43.0.20", "k8s-services"}, {"Storage", "10Gi", "k8s-storage"}, {"Nodes", "Not ready", "k8s-nodes"}, {"Events", "Back-off restarting failed container web", "k8s-events"}} {
		w.tab(v.tab)
		w.until(v.shows, true)
		w.picture(v.picture)
	}
	w.tab("Nodes")
	w.until("cp-1", true)
	w.click("cp-1")
	w.click("Keep new pods off")
	w.until("cp-1 takes no new pods", true)
	w.until("Ready, no new pods", true)
	w.exactly("Allow new pods")
	w.click("Empty the node")
	w.until("These move: shop/web-2-a.", true)
	w.picture("k8s-empty")
	kube.Answer("POST /api/v1/namespaces/shop/pods/web-2-a/eviction", func(http.ResponseWriter, *http.Request) { kube.Set("/api/v1/namespaces/shop/pods/web-2-a", "") })
	w.click("Empty it")
	w.until("The node is empty.", true)
	w.click("Close")
	w.tracked()
}

func TestKubeYAML(t *testing.T) {
	w, kube, _ := kubeOpen(t)
	w.click("Config")
	w.until("settings", true)
	w.click("settings")
	w.click("Details")
	w.click("YAML")
	w.holds("YAML", "[hidden]")
	w.click("Change it")
	w.holds("YAML", "color: blue")
	w.until("See what changes", true)
	w.picture("k8s-yaml")
	const path = "/api/v1/namespaces/shop/configmaps/settings"
	edit := func(text string) {
		t.Helper()
		a, _ := w.AccessByRole(ui.RoleTextField, "YAML")
		w.ClickAt(ui.Point{X: a.Bounds.X + a.Bounds.W/2, Y: a.Bounds.Y + 30})
		w.Command("selectAll")
		w.Type(text)
	}
	edit("nonsense: [")
	w.click("See what changes")
	w.until("This is not valid YAML.", true)
	text := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: settings, namespace: shop, resourceVersion: \"3\"}\ndata: {color: green}\n"
	edit(text)
	w.click("See what changes")
	w.until("Apply it", true)
	w.picture("k8s-changes")
	if !strings.Contains(kube.Object(path), "blue") {
		t.Error("it changed before anyone agreed")
	}
	w.click("Apply it")
	w.until("The cluster has the changes", true)
	if !strings.Contains(kube.Object(path), "green") {
		t.Errorf("the object is %s", kube.Object(path))
	}
	w.click("Back")

	// The values of a secret show only when asked for.
	w.click("Config maps")
	w.click("Secrets")
	w.until("database", true)
	w.click("database")
	w.click("Details")
	w.until("Opaque", true)
	w.click("YAML")
	w.until("The values are hidden.", true)
	w.holds("YAML", "password")
	if a, _ := w.AccessByRole(ui.RoleTextField, "YAML"); strings.Contains(a.Value, servertest.Password) {
		t.Error("the page shows the secret")
	}
	w.click("Change it")
	w.until("Show the values of “database”?", true)
	w.picture("k8s-secret")
	w.click("Go on")
	w.holds("YAML", servertest.Password)
	w.click("Cancel")
	w.until("The values are hidden.", true)
	w.click("Back")

	w.click("Add from YAML")
	w.until("One object or several", true)
	w.Type("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: extra, namespace: shop}\ndata: {a: b}\n---\napiVersion: v1\nkind: Nothing\nmetadata: {name: x}\n")
	w.click("See what changes")
	w.until("The cluster refuses some of it.", true)
	w.picture("k8s-import")
	w.click("Apply it")
	w.until("One object or several", false)
	if kube.Object("/api/v1/namespaces/shop/configmaps/extra") == "" {
		t.Error("nothing was added")
	}
	w.tracked()
}
