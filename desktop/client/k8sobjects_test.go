package client

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

func TestKubeObjects(t *testing.T) {
	c, kube, id := withKube(t)
	ctx := t.Context()
	at := func(kind, name string) KubeRef { return KubeRef{id, kind, "shop", name} }

	if all, err := c.Namespaces(ctx, id); err != nil || strings.Join(all, " ") != "default kube-system shop" {
		t.Errorf("namespaces %q %v", all, err)
	}
	all, more, err := c.Objects(ctx, id, "deployment", "")
	if err != nil || more || len(all) != 1 || all[0].Name != "web" || all[0].Namespace != "shop" || all[0].Summary["ready"] != "1/2" || all[0].Created.Unix() != 1780300800 {
		t.Errorf("deployments %+v %v", all, err)
	}
	if all, _, err := c.Objects(ctx, id, "pod", "default"); err != nil || len(all) > 0 {
		t.Errorf("another namespace has %+v %v", all, err)
	}
	_, _, err = c.Objects(ctx, id, "nothing", "")
	refused(t, err, "Unknown or unsupported kind.")
	kube.Refuse("GET /api/v1/pods", 500)
	_, _, err = c.Objects(ctx, id, "pod", "")
	refused(t, err, "The cluster does not answer")
	kube.Refuse("GET /api/v1/pods", 0)

	d, err := c.Object(ctx, at("deployment", "web"))
	if err != nil || len(d.Pods) != 2 || d.Pods[0].Reason != "CrashLoopBackOff" || d.Labels["app"] != "web" || len(d.Sections) == 0 {
		t.Errorf("the deployment is %+v %v", d, err)
	}
	if d, err = c.Object(ctx, at("pod", "web-2-b")); err != nil || len(d.Containers) != 2 || d.Containers[0].Waiting == nil || d.Containers[0].Restarts != 7 || len(d.Owners) != 2 {
		t.Errorf("the pod is %+v %v", d, err)
	}
	if d, err = c.Object(ctx, at("secret", "database")); err != nil || strings.Contains(d.YAML, servertest.Password) || strings.Contains(d.YAML, "dGlnZXItNDI") || !strings.Contains(d.YAML, "password") {
		t.Errorf("the secret shows %+v %v", d, err)
	}
	_, err = c.Object(ctx, at("pod", "gone"))
	refused(t, err, "It is not there any more.")

	if all, err := c.KubeEvents(ctx, id, "shop", ""); err != nil || len(all) != 1 || all[0].Reason != "BackOff" || all[0].Count != 12 || all[0].Last.IsZero() {
		t.Errorf("events %+v %v", all, err)
	}
	if text, err := c.PodLog(ctx, id, "shop", "web-2-a", "", false); err != nil || !strings.HasPrefix(text, "listening on 8080\n") {
		t.Errorf("the log is %q %v", text, err)
	}
	if text, err := c.PodLog(ctx, id, "shop", "web-2-a", "web", true); err != nil || text != "out of memory\n" {
		t.Errorf("the log before is %q %v", text, err)
	}
	if v, err := c.NodeGuests(ctx, id); err != nil || len(v) != 2 || v[0].VMID != 0 {
		t.Errorf("guests of the nodes %+v %v", v, err)
	}
}

func TestKubeChanges(t *testing.T) {
	c, kube, id := withKube(t)
	ctx := t.Context()
	web, settings := KubeRef{id, "deployment", "shop", "web"}, KubeRef{id, "configmap", "shop", "settings"}

	// YAML, first as a try.
	yaml, err := c.Manifest(ctx, settings)
	if err != nil || !strings.Contains(yaml, "color: blue") {
		t.Fatalf("the YAML is %q %v", yaml, err)
	}
	next := strings.Replace(yaml, "blue", "green", 1)
	got, err := c.Apply(ctx, settings, next, true)
	if err != nil || len(got) != 1 || got[0].Action != "update" || !strings.Contains(got[0].Before, "blue") || !strings.Contains(got[0].After, "green") {
		t.Errorf("a try gave %+v %v", got, err)
	}
	const path = "/api/v1/namespaces/shop/configmaps/settings"
	if !strings.Contains(kube.Object(path), "blue") {
		t.Error("a try changed the object")
	}
	if got, err = c.Apply(ctx, settings, next, false); err != nil || got[0].Action != "update" || !strings.Contains(kube.Object(path), "green") {
		t.Errorf("applied %+v %v", got, err)
	}
	_, err = c.Apply(ctx, settings, strings.Replace(next, "name: settings", "name: other", 1), true)
	refused(t, err, "must stay as they are")
	_, err = c.Apply(ctx, settings, "a: [", true)
	refused(t, err, "This is not valid YAML. ")
	kube.Refuse("PUT "+path, 409)
	if got, err = c.Apply(ctx, settings, next, false); err != nil || !strings.Contains(got[0].Problem(), "someone else changed it") {
		t.Errorf("a conflict %+v %v", got, err)
	}

	// A secret shows its values only to change them, and never in a try.
	secret := KubeRef{id, "secret", "shop", "database"}
	if yaml, err = c.Manifest(ctx, secret); err != nil || !strings.Contains(yaml, servertest.Password) {
		t.Errorf("the secret to change is %q %v", yaml, err)
	}
	if got, err = c.Apply(ctx, secret, strings.Replace(yaml, servertest.Password, "lion-1", 1), true); err != nil || strings.Contains(got[0].Before+got[0].After, servertest.Password) || strings.Contains(got[0].After, "lion-1") {
		t.Errorf("a try of a secret shows %+v %v", got, err)
	}

	text := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: extra}\ndata: {a: b}\n---\napiVersion: v1\nkind: Nothing\nmetadata: {name: x}\n"
	if got, err = c.ImportYAML(ctx, id, "shop", text, true); err != nil || len(got) != 2 || got[0].Action != "create" || got[0].Namespace != "shop" || got[1].Problem() == "" {
		t.Errorf("an import would do %+v %v", got, err)
	}
	if got, err = c.ImportYAML(ctx, id, "shop", text, false); err != nil || got[0].Action != "create" || kube.Object("/api/v1/namespaces/shop/configmaps/extra") == "" {
		t.Errorf("an import did %+v %v", got, err)
	}
	_, err = c.ImportYAML(ctx, id, "shop", "x: 1", true)
	refused(t, err, "no Kubernetes object")

	// Daily work.
	sent := func(call string) {
		t.Helper()
		if all := kube.Changes(); !slices.Contains(all, call) {
			t.Errorf("sent %q, not %q", all, call)
		}
	}
	kube.Changes()
	if err := c.Restart(ctx, web); err != nil {
		t.Error(err)
	}
	sent("PATCH /apis/apps/v1/namespaces/shop/deployments/web")
	if err := c.Scale(ctx, web, 3); err != nil {
		t.Error(err)
	}
	sent("PATCH /apis/apps/v1/namespaces/shop/deployments/web/scale")
	refused(t, c.Scale(ctx, web, 1001), "between 0 and 1000")
	refused(t, c.Restart(ctx, settings), "Action not available")
	v, err := c.Revisions(ctx, web)
	if err != nil || len(v) != 2 || !v[0].Current || v[1].Number != 1 || v[1].Images[0] != "shop/web:1" {
		t.Errorf("revisions %+v %v", v, err)
	}
	if err := c.RollBackTo(ctx, web, 1); err != nil {
		t.Error(err)
	}
	refused(t, c.RollBackTo(ctx, web, 9), "not there")
	kube.Changes()
	if err := c.DeletePod(ctx, KubeRef{id, "pod", "shop", "web-2-b"}); err != nil {
		t.Error(err)
	}
	sent("DELETE /api/v1/namespaces/shop/pods/web-2-b")

	if err := c.Cordon(ctx, id, "cp-1", true); err != nil || !strings.Contains(kube.Object("/api/v1/nodes/cp-1"), `"unschedulable":true`) {
		t.Errorf("the node is %s %v", kube.Object("/api/v1/nodes/cp-1"), err)
	}
	if err := c.Cordon(ctx, id, "cp-1", false); err != nil {
		t.Error(err)
	}
	kube.Changes()
	drain, err := c.Drain(ctx, id, "cp-1", false, true)
	if err != nil || len(drain.Remaining) != 1 || drain.Done || len(kube.Changes()) > 0 {
		t.Errorf("a try to empty the node: %+v %v", drain, err)
	}
}

func TestPodShell(t *testing.T) {
	c, _, id := withKube(t)
	ctx := t.Context()
	s, err := c.OpenPodShell(ctx, id, "shop", "web-2-a", "web")
	if err != nil {
		t.Fatal(err)
	}
	reads := func(want string) {
		t.Helper()
		got := make([]byte, 100)
		if n, err := s.Read(got); err != nil || string(got[:n]) != want {
			t.Errorf("read %q %v, not %q", got[:n], err, want)
		}
	}
	reads("$ ")
	if _, err := s.Write([]byte("lé")); err != nil {
		t.Fatal(err)
	}
	reads("typed lé")
	if err := s.Resize(80, 24); err != nil {
		t.Fatal(err)
	}
	reads(`size {"Width":80,"Height":24}`)
	if _, err := s.Write([]byte("exit")); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(make([]byte, 100)); !errors.Is(err, io.EOF) {
		t.Errorf("after the end: %d %v", n, err)
	}
	_ = s.Close()

	_, err = c.OpenPodShell(ctx, id, "shop", "web-2-b", "web")
	refused(t, err, "The container is not running.")
	_, err = c.OpenPodShell(ctx, id, "shop", "web-2-a", "other")
	refused(t, err, "does not have this container")
}
