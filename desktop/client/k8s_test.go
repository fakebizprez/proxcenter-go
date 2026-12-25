package client

import (
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// withKube returns a client on a server with one Kubernetes cluster, and its id.
func withKube(t *testing.T) (*Client, *servertest.Kube, string) {
	t.Helper()
	kube := servertest.NewKube(t)
	c, ctx := trusted(t, servertest.Start(t)), t.Context()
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
	return c, kube, id
}

// refused checks the words of a refusal, which are always a sentence.
func refused(t *testing.T, err error, words string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), words) {
		t.Errorf("the refusal is %v, not %q", err, words)
		return
	}
	if text := err.Error(); !strings.HasSuffix(text, ".") || strings.ToUpper(text[:1]) != text[:1] {
		t.Errorf("%q is no sentence", text)
	}
	if SignedOut(err) {
		t.Errorf("%v would sign the user out", err)
	}
}

func TestKubes(t *testing.T) {
	c, kube, id := withKube(t)
	ctx := t.Context()

	// What a kubeconfig leads to.
	found, err := c.CheckConfig(ctx, kube.Config(), "", false)
	if err != nil || strings.Join(found.Contexts, " ") != "lab old" || found.Preview.Context != "lab" || found.Preview.Server != kube.URL || found.Answer.Version != "v1.34.2+k3s1" ||
		found.Answer.Ready != 1 || found.Answer.Total == nil || *found.Answer.Total != 2 || found.Problem() != "" {
		t.Errorf("tried %+v %v", found, err)
	}
	if found, err = c.CheckConfig(ctx, kube.Config(), "old", false); err != nil || found.Problem() != "The cluster refuses the credential ProxCenter has for it." {
		t.Errorf("a wrong token: %+v %v", found, err)
	}
	_, err = c.CheckConfig(ctx, "kind: Config", "", false)
	refused(t, err, "has no context")
	program := strings.Replace(kube.Config(), "{token: "+k8stest.Token+"}", "{exec: {command: aws}}", 1)
	_, err = c.CheckConfig(ctx, program, "lab", false)
	refused(t, err, "It must not run a program to sign in.")
	refused(t, err, "neither a token nor a client certificate")

	// A token of its own.
	found, err = c.CheckConfig(ctx, TokenConfig(kube.URL, k8stest.Token, "", true), "", true)
	if err != nil || found.Problem() != "" || found.Preview.Credential != "token" {
		t.Errorf("a token: %+v %v", found, err)
	}
	_, err = c.CheckConfig(ctx, TokenConfig(kube.URL, k8stest.Token, "", true), "", false)
	refused(t, err, "does not check the certificate")
	if found, err = c.CheckConfig(ctx, strings.Replace(kube.Config(), "example.com", "other.test", 1), "lab", false); err != nil || found.Problem() == "" {
		t.Errorf("a certificate for another name: %+v %v", found, err)
	}
	if found, err = c.CheckConfig(ctx, TokenConfig(kube.URL, k8stest.Token, kube.CA(), false), "", false); err != nil || found.Problem() != "" {
		t.Errorf("its own certificate: %+v %v", found, err)
	}

	all, err := c.Kubes(ctx)
	if err != nil || len(all) != 1 || all[0].ID != id || all[0].Name != "lab" || all[0].Source != "imported" || all[0].Pods == nil {
		t.Fatalf("clusters %+v %v", all, err)
	}
	if k, err := c.CheckKube(ctx, id); err != nil || k.State != "degraded" || k.Version != "v1.34.2+k3s1" || k.Health.Ready == nil || *k.Health.Ready != 1 {
		t.Errorf("checked %+v %v", k, err)
	}
	if err := c.RenameKube(ctx, id, "home"); err != nil {
		t.Error(err)
	}
	refused(t, c.RenameKube(ctx, id, strings.Repeat("x", 101)), "name")
	if err := c.ReplaceConfig(ctx, id, kube.Config(), "old", false); err != nil {
		t.Error(err)
	}
	if k, err := c.CheckKube(ctx, id); err != nil || k.Name != "home" || k.State != "unreachable" {
		t.Errorf("with another credential %+v %v", k, err)
	}
	_, err = c.AddKube(ctx, "two", kube.Config(), "old", false)
	refused(t, err, "refuses this credential")
	_, err = c.AddKube(ctx, "two", TokenConfig("https://192.0.2.1:1", "x", "", false), "proxcenter", false)
	refused(t, err, "does not answer")

	if left, err := c.RemoveKube(ctx, id, false); err != nil {
		t.Errorf("removed with %+v %v", left, err)
	}
	if all, err := c.Kubes(ctx); err != nil || len(all) > 0 {
		t.Errorf("after the removal %+v %v", all, err)
	}
	_, err = c.CheckKube(ctx, id)
	refused(t, err, "Cluster not found")
}
