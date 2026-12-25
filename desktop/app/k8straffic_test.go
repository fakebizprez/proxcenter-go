package app

import (
	"strings"
	"testing"
)

func TestKubeTraffic(t *testing.T) {
	w, kube, _ := kubeFull(t)
	kube.Mesh()
	w.click("Safety")
	w.tab("Traffic")
	w.until("Istio counted the last 15 minutes.", true)
	w.until("not in the mesh", true)
	w.until("120 requests", true)
	w.picture("k8s-traffic")
	w.click("not in the mesh to web")
	w.until("Encrypted by Istio", true)
	w.click("Suggest a rule")
	w.until("A rule for “web” in “shop”", true)
	w.until("it has no proxy of Istio", true)
	w.until("cart, all ports", true)
	w.picture("k8s-traffic-rule")
	w.click("cart, all ports")
	w.click("I have checked who must reach it")
	kube.Changes()
	w.click("Write the rule")
	w.until("is written", true)
	if sent := strings.Join(kube.Changes(), "\n"); !strings.Contains(sent, "networkpolicies") || strings.Contains(sent, "cart") {
		t.Errorf("sent %s", sent)
	}
	w.tracked()
}

func TestPodFiles(t *testing.T) {
	w, _, _ := kubeFull(t)
	w.tab("Pods")
	w.until("web-2-a", true)
	w.click("web-2-a")
	w.click("Details")
	w.until("Log", true)
	w.tab("Files")
	w.until("hello.txt", true)
	w.picture("k8s-files")
	w.click("etc")
	w.click("Open")
	w.until("web.conf", true)
	w.click("web.conf")
	files := w.saves()
	w.click("Save a copy")
	w.until("“web.conf” is saved", true)
	if v, _ := files.Load("web.conf"); v != "content of /etc/web.conf" {
		t.Errorf("the file holds %q", v)
	}
	w.click("Up")
	w.until("hello.txt", true)
	w.tracked()
}

func TestForEveryKube(t *testing.T) {
	w, _, _ := kubeFull(t)
	c, ctx := w.app.client, t.Context()
	w.click("Back")
	w.until("For all clusters", true)
	w.click("For all clusters")
	w.until("Terminals and files of pods can be opened", true)
	before, err := c.PodAccess(ctx)
	if err != nil {
		t.Fatal(err)
	}
	w.click("Terminals and files of pods can be opened")
	w.click("A check of a cluster may act as one of its nodes")
	w.picture("k8s-for-all")
	w.click("Save")
	w.until("Saved for all clusters", true)
	now, err := c.PodAccess(ctx)
	node, err2 := c.ActsAsNode(ctx)
	if err != nil || err2 != nil || now == before || !node {
		t.Errorf("pods %v, node %v, %v %v", now, node, err, err2)
	}
	w.tracked()
}
