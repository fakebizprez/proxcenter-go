package app

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// takes chooses an option of a list. It tries again while the dialog still moves
// or the options are not there yet.
func (w *window) takes(field, option string) {
	w.t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); w.Frame() {
		a, ok := w.AccessByRole(ui.RolePopUpButton, field)
		if ok && a.Value == option {
			return
		}
		if ok {
			w.ClickAt(ui.Point{X: a.Bounds.X + a.Bounds.W/2, Y: a.Bounds.Y + a.Bounds.H/2})
			_ = w.Click(option)
		}
		w.Advance(50 * time.Millisecond)
		time.Sleep(5 * time.Millisecond)
	}
	w.t.Fatalf("%s has no %q, it shows %q", field, option, w.Texts())
}

func TestKubeProjects(t *testing.T) {
	w, kube, id := kubeOpen(t)
	ctx, c := t.Context(), w.app.client
	if err := c.AddAccount(ctx, "Grace", "grace@example.test", password); err != nil {
		t.Fatal(err)
	}
	w.click("People")
	w.until("No projects.", true)
	w.click("New project")
	w.fill("Name", "web-team")
	w.fill("Description", "The shop")
	w.fill("Processors", "4")
	w.fill("Pods", "many")
	w.click("Save")
	w.until("Keep its network separate", true)
	w.refill("Pods", "20")
	w.picture("k8s-project")
	w.click("Save")
	w.until("“web-team” is saved", true)
	w.until("4 processors, 20 pods", true)
	w.click("web-team")

	w.click("Its namespaces")
	w.until("It has none yet.", true)
	w.takes("Another namespace", "shop")
	w.click("Put it in")
	w.until("“shop” belongs to the project", true)
	w.exactly("Take out")
	w.picture("k8s-project-namespaces")
	w.click("Close")
	w.until("Another namespace", false)
	if !strings.Contains(kube.Object("/api/v1/namespaces/shop"), `"proxcenter.io/project":"web-team"`) {
		t.Errorf("the namespace is %s", kube.Object("/api/v1/namespaces/shop"))
	}

	// Members.
	w.click("Members")
	w.until("Nobody yet.", true)
	w.takes("Who", "Grace")
	w.until("opens terminals", true)
	w.click("Owner")
	w.until("makes and deletes its namespaces", true)
	w.click("Add")
	w.until("The role is given", true)
	w.exactly("Take the role away")
	w.picture("k8s-members")
	projects, err := c.KubeProjects(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if m, err := c.ProjectMembers(ctx, projects.Projects[0].ID); err != nil || len(m) != 1 || m[0].Role.ID != client.ProjectRoles[0].ID {
		t.Errorf("the members are %+v %v", m, err)
	}
	w.click("Take the role of Grace away")
	w.until("They can no longer work in this project.", true)
	w.click("Go on")
	w.until("Grace is no longer a member", true)
	w.until("Nobody yet.", true)
	w.click("Close")
	w.until("Nobody yet.", false)

	w.click("What members may open")
	w.click("Services on a port of every node")
	w.picture("k8s-exposure")
	w.click("Save")
	w.until("What members may open is saved", true)
	w.picture("k8s-projects")

	// Namespaces.
	w.tab("Namespaces")
	w.until("kube-system", true)
	w.click("New namespace")
	w.fill("Name", "shop-test")
	w.takes("Project", "web-team")
	w.picture("k8s-namespace-new")
	w.click("Make it")
	w.until("“shop-test” is there", true)
	w.exactly("shop-test")
	w.until("0 of 20", true)
	if o := kube.Object("/api/v1/namespaces/shop-test/resourcequotas/proxcenter-quota"); !strings.Contains(o, `"pods":"20"`) {
		t.Errorf("the limits are %s", o)
	}
	w.click("shop")
	w.click("Change")
	w.until("2 pods, 1 deployment", true)
	w.fill("Labels", "no value")
	w.click("Save")
	w.until("One on each line", true)
	w.refill("Labels", "team=web")
	w.picture("k8s-namespace")
	w.click("Save")
	w.until("“shop” is saved", true)
	if !strings.Contains(kube.Object("/api/v1/namespaces/shop"), `"team":"web"`) {
		t.Errorf("the namespace is %s", kube.Object("/api/v1/namespaces/shop"))
	}
	w.picture("k8s-namespaces")

	// It goes only with its name typed, and never one of the system.
	w.click("kube-system")
	w.click("Delete the namespace")
	w.until("belongs to the system and cannot be deleted", true)
	w.click("shop")
	w.click("Delete the namespace")
	w.until("Everything in it is gone for good, with the data of its volumes. It has 2 pods", true)
	w.fill("Type its name to go on", "sho")
	w.picture("k8s-namespace-delete")
	w.click("Delete it")
	w.Advance(time.Second)
	if kube.Object("/api/v1/namespaces/shop") == "" {
		t.Fatal("it was deleted without its whole name")
	}
	w.refill("Type its name to go on", "shop")
	w.click("Delete it")
	w.until("“shop” is being deleted", true)
	if kube.Object("/api/v1/namespaces/shop") != "" {
		t.Error("the namespace is still there")
	}

	w.tab("Projects")
	w.until("web-team", true)
	w.click("web-team")
	w.click("Delete the project")
	w.until("Its members lose their rights in it.", true)
	w.fill("Type its name to go on", "web-team")
	w.click("Delete it")
	w.until("“web-team” is deleted", true)
	w.until("No projects.", true)
	if kube.Object("/api/v1/namespaces/shop-test") == "" {
		t.Error("the namespace went with the project")
	}
	w.tracked()
}

func TestKubectl(t *testing.T) {
	w, kube, id := kubeOpen(t)
	ctx, c := t.Context(), w.app.client
	accounts, err := c.Accounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	kube.Tokens(accounts[0].ID)
	w.click("People")
	w.tab("kubectl")
	w.until("This is switched off for this cluster.", true)
	w.click("Settings")
	w.click("People can use kubectl this way")
	w.refill("Hours an access lasts", "99")
	w.click("Save")
	w.until("From 1 to 24.", true)
	w.refill("Hours an access lasts", "4")
	w.picture("k8s-kubectl-settings")
	w.click("Save")
	w.until("The settings are saved", true)
	w.until("Set up a second factor for your account first.", true)
	w.picture("k8s-kubectl-factor")

	type enrollment struct {
		Data struct {
			Secret string `json:"secret"`
			Token  string `json:"enrollToken"`
		} `json:"data"`
	}
	e, err := client.Send[enrollment](ctx, c, "POST", "/api/v1/auth/2fa/enroll/start", map[string]string{"password": password})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Send[enrollment](ctx, c, "POST", "/api/v1/auth/2fa/enroll/verify", map[string]string{"enrollToken": e.Data.Token, "code": servertest.Code(e.Data.Secret, 0)}); err != nil {
		t.Fatal(err)
	}
	w.click("Refresh")
	w.until("Set up a second factor", false)
	w.click("Get a kubeconfig")
	w.until("Code of your second factor", true)
	w.fill("Your password", "wrong")
	w.fill("Code of your second factor", servertest.Code(e.Data.Secret, 0))
	w.click("Get it")
	w.until("The password or the code is wrong.", true)
	w.picture("k8s-kubectl-ask")
	w.refill("Your password", password)
	w.fill("Code of your second factor", servertest.Code(e.Data.Secret, 0))
	w.click("Get it")
	w.until("It is shown only now.", true)
	w.picture("k8s-kubeconfig")
	w.click("Copy")
	w.until("The kubeconfig is copied", true)
	w.click("Save as a file")
	w.until("The kubeconfig is saved", true)
	text := w.Clipboard()
	if !strings.Contains(text, "apiVersion: v1") || string(w.file) != text {
		t.Errorf("copied %d bytes and saved %d", len(text), len(w.file))
	}
	w.click("Close")
	w.until("It is shown only now.", false)
	w.until("ends on", true)
	w.picture("k8s-kubectl")
	w.click("End my access")
	w.until("The kubeconfig stops working at once.", true)
	w.click("Go on")
	w.until("The access has ended", true)
	w.click("Ended sessions")
	w.until("its user ended it", true)
	w.picture("k8s-kubectl-sessions")

	// The other way, and a limit.
	w.click("Straight to the cluster")
	w.until("This is switched off for this cluster.", true)
	w.click("Settings")
	w.click("People can use kubectl this way")
	w.click("Save")
	w.until("none. A new one lasts 8 hours.", true)
	w.click("Get a kubeconfig")
	w.until("Code of your second factor", true)
	w.fill("Your password", password)
	w.fill("Code of your second factor", servertest.Code(e.Data.Secret, 1))
	w.click("Get it")
	w.until(servertest.KubectlToken, true)
	w.click("Close")
	w.until(servertest.KubectlToken, false)
	w.click("Limits of people")
	w.takes("Who", "ada@example.test")
	w.click("No kubectl")
	w.click("Set the limit")
	w.until("ada@example.test is limited", true)
	w.exactly("Remove the limit")
	w.picture("k8s-kubectl-limits")
	w.click("Close")
	w.until("An administrator does not let you use kubectl here.", true)
	if k, err := c.Kubectl(ctx, id, client.Direct); err != nil || k.Access != nil || k.Limit != "none" {
		t.Errorf("limited: %+v %v", k, err)
	}
	w.tracked()
}

func TestKubeStores(t *testing.T) {
	w, kube, _ := kubeOpen(t)
	kube.Set("/api/v1/namespaces/shop/serviceaccounts/default", `{"kind":"ServiceAccount"}`)
	address, _ := servertest.NewRegistry(t)
	w.click("Image registries")
	w.until("No registries.", true)
	w.click("Add a registry")
	w.fill("Name", "ours")
	w.fill("Address", address)
	w.fill("User name", servertest.RegistryUser)
	w.fill("Password or token", "wrong")
	w.click("Do not check its certificate")
	w.until("Someone in between can then read the password.", true)
	w.picture("k8s-registry")
	w.click("Save")
	w.until("“ours” is saved, but does not work. It refuses the user name or the password.", true)
	w.exactly("ours")
	w.click("ours")
	w.click("Change")
	w.until("Leave it empty to keep the one that is set.", true)
	w.fill("Password or token", servertest.RegistryPassword)
	w.click("Save")
	w.until("“ours” works", true)
	w.exactly("Works")
	w.picture("k8s-registries")
	w.click("Its images")
	w.until("shop/web", true)
	w.click("shop/web")
	w.until("Versions: 1, 2", true)
	w.picture("k8s-registry-images")
	w.click("Close")
	w.until("shop/web", false)
	w.click("Logins in clusters")
	w.until("It is in no namespace yet.", true)
	w.takes("Cluster", "lab")
	w.until("Namespace", true)
	w.takes("Namespace", "shop")
	w.click("Write it")
	w.until("The login is in “shop”", true)
	w.until("lab / shop / registry-login", true)
	w.picture("k8s-logins")
	if !strings.Contains(kube.Object("/api/v1/namespaces/shop/secrets/registry-login"), "dockerconfigjson") {
		t.Error("the login is not in the cluster")
	}
	w.click("Take out shop/registry-login")
	w.until("New pods there can no longer get private images", true)
	w.click("Go on")
	w.until("The login is taken out", true)
	w.click("Close")
	w.until("Write it into a namespace", false)
	w.click("Delete the registry")
	w.until("ProxCenter forgets it and its password.", true)
	w.click("Go on")
	w.until("No registries.", true)

	w.click("Backup targets")
	w.until("No targets.", true)
	w.click("Add a target")
	w.fill("Name", "minio")
	w.fill("Address", servertest.NewBucket(t))
	w.fill("Bucket", "backups")
	w.fill("Access key", "wrong")
	w.fill("Secret key", "secret")
	w.click("Do not check its certificate")
	w.click("Try it")
	w.until("It refuses the user name or the password.", true)
	w.refill("Access key", "right")
	w.click("Try it")
	w.until("The bucket can be used.", true)
	w.picture("k8s-target")
	w.click("Save")
	w.until("“minio” is saved", true)
	w.until("no cluster", true)
	w.picture("k8s-targets")
	w.click("minio")
	w.click("Delete the target")
	w.until("The backups in it stay", true)
	w.click("Go on")
	w.until("No targets.", true)
	if all, err := w.app.client.BackupTargets(t.Context()); err != nil || len(all) != 0 {
		t.Errorf("the targets are %+v %v", all, err)
	}
	w.tracked()
}

func TestReadLabels(t *testing.T) {
	m, ok := readLabels(" team = web \n\nempty=\n")
	if !ok || len(m) != 2 || m["team"] != "web" || labelLines(m) != "empty=\nteam=web" {
		t.Errorf("%q %v", m, ok)
	}
	for _, text := range []string{"team", "=web"} {
		if _, ok := readLabels(text); ok {
			t.Errorf("it takes %q", text)
		}
	}
	if !slices.Equal([]int{upTo(24, " 4 "), upTo(24, "25"), upTo(24, "0"), upTo(24, "x")}, []int{4, 0, 0, 0}) {
		t.Error("upTo")
	}
}

// Someone who may only look sees the cluster, and what the server refuses changes
// nothing.
func TestKubeViewer(t *testing.T) {
	server := servertest.Start(t)
	w, kube := kubeOn(t, server.URL)
	id := w.opens(kube)
	ctx, c := t.Context(), w.app.client
	if err := c.SaveKubeProject(ctx, id, client.KubeProject{Name: "web-team"}); err != nil {
		t.Fatal(err)
	}
	projects, err := c.KubeProjects(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	project := projects.Projects[0].ID
	if err := c.JoinProject(ctx, id, project, "shop", true); err != nil {
		t.Fatal(err)
	}
	if err := c.AddAccount(ctx, "Grace", "grace@example.test", password); err != nil {
		t.Fatal(err)
	}
	accounts, err := c.Accounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range accounts {
		if a.Name == "Grace" {
			if err := c.GiveRole(ctx, a.ID, client.ProjectRoles[2].ID, client.OneProject, project); err != nil {
				t.Fatal(err)
			}
		}
	}

	g := open(t, &keeper{})
	g.until("Connect to ProxCenter", true)
	g.fill("Server", server.URL)
	g.click("Connect")
	g.until("Trust this certificate?", true)
	g.click("Trust it")
	g.until("Forgot", false)
	g.until("Email", true)
	g.fill("Email", "grace@example.test")
	g.fill("Password", password)
	g.click("Sign in")
	g.until("Kubernetes clusters", true)
	g.click("Kubernetes clusters")
	g.exactly("lab")
	g.click("lab")
	g.click("Open")
	g.until("1/2", true)
	g.click("web")
	kube.Changes()
	g.click("Restart")
	g.click("Go on")
	g.until("Your roles do not allow this.", true)
	if all := kube.Changes(); len(all) > 0 {
		t.Errorf("a viewer sent %q", all)
	}
	g.click("People")
	g.until("web-team", true)
	g.click("web-team")
	g.click("Delete the project")
	g.click("New project")
	g.Advance(time.Second)
	if g.HasText("Its members lose their rights") || g.HasText("Keep its network separate") {
		t.Error("a viewer is offered what only administrators do")
	}
	g.picture("k8s-viewer")
	g.tab("Namespaces")
	g.exactly("shop")
	if g.HasExactText("kube-system") {
		t.Error("a member of a project sees another namespace")
	}
	g.click("shop")
	g.click("Delete the namespace")
	g.until("Everything in it is gone for good", true)
	g.Advance(20 * time.Second) // until the notice from before is gone
	g.until("Your roles do not allow this.", false)
	g.fill("Type its name to go on", "shop")
	g.click("Delete it")
	g.until("Your roles do not allow this.", true)
	if kube.Object("/api/v1/namespaces/shop") == "" {
		t.Error("a viewer deleted a namespace")
	}
}
