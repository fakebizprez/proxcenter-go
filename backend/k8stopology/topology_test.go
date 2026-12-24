package k8stopology

import (
	"net/netip"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8snodes"
)

func object(namespace, name string, more k8s.Object) any {
	o := k8s.Object{"metadata": k8s.Object{"namespace": namespace, "name": name, "uid": name}}
	for key, value := range more {
		o[key] = value
	}
	return o
}

func empty() kinds {
	all := kinds{}
	for _, l := range lists {
		all[l.name] = &listing{}
	}
	return all
}

// The harness has no cluster with so many pods.
func TestIncomplete(t *testing.T) {
	all := empty()
	spec := k8s.Object{"template": k8s.Object{"spec": k8s.Object{"volumes": []any{k8s.Object{"persistentVolumeClaim": k8s.Object{"claimName": "data"}}}}}}
	all["statefulsets"].items = []any{object("a", "db", k8s.Object{"spec": spec})}
	pod := object("a", "db-0", nil).(k8s.Object)
	pod["metadata"].(k8s.Object)["ownerReferences"] = []any{k8s.Object{"uid": "db"}}
	pod["metadata"].(k8s.Object)["labels"] = k8s.Object{"app": "db"}
	*all["pods"] = listing{items: []any{pod}, more: true}
	all["services"].items = []any{object("a", "db", k8s.Object{"spec": k8s.Object{"selector": k8s.Object{"app": "db"}}}), object("a", "other", nil)}
	all["pvcs"].unreadable = true
	g := graphOf(all, "")
	for key, want := range map[string]bool{"a/podGroup/db": true, "a/svc/db": true, "a/svc/other": false, "a/pvc/data": true, "a/statefulset/db": false} {
		if r := g.byID[key]; r == nil || r.Incomplete != want || !r.Healthy {
			t.Errorf("%s: %+v", key, r)
		}
	}
	all["pvcs"].unreadable = false
	if r := graphOf(all, "").byID["a/pvc/data"]; r.Healthy || r.Reason != "Missing" {
		t.Errorf("a claim that is not there: %+v", r)
	}
	for _, one := range g.groups() {
		if one.Key == "a/db" && (one.Label != "db" || one.Namespace != "a" || one.Count != 4) {
			t.Errorf("%+v", one)
		}
	}
}

func TestFind(t *testing.T) {
	const id = "aaaaaaaa-2222-4333-8444-555555555555"
	machine := func(connection string, vmid int, name, uuid, ip string) k8snodes.Machine {
		m := k8snodes.Machine{Guest: k8snodes.Guest{Connection: connection, VMID: vmid, Name: name}, UUID: uuid}
		if ip != "" {
			m.IPs = []netip.Addr{netip.MustParseAddr(ip)}
		}
		return m
	}
	all := []k8snodes.Machine{machine("a", 1, "one", id, "10.0.0.1"), machine("a", 2, "two", "", "10.0.0.2"), machine("b", 2, "Three.lab", "", "10.0.0.3"), machine("b", 4, "", "", "")}
	recorded := []k8snodes.Recorded{{Node: "two", Connection: "b", VMID: 2}, {Node: "one", Connection: "b", VMID: 99}}
	for _, c := range []struct {
		name, uuid, provider, ip string
		key, reason              string
		guest                    int
	}{
		{name: "two", uuid: id, key: "authoritative", guest: 2},
		{name: "one", key: "name", guest: 0}, // the recorded one is gone
		{name: "x", uuid: "AAAAAAAA-2222-4333-8444-555555555555", provider: "proxmox://lab/4", key: "uuid", guest: 0},
		{name: "x", uuid: "not one", provider: "proxmox://lab/4", key: "providerID", guest: 3},
		{name: "one", provider: "proxmox://lab/2", ip: "10.0.0.1", reason: "ambiguous"},
		{name: "x", provider: "proxmox://lab/-1", ip: "10.0.0.3", key: "ip", guest: 2},
		{name: "three.other", ip: "10.0.0.9", key: "name", guest: 2},
		{name: "", reason: "none"},
	} {
		n := node{Name: c.name, IP: c.ip}
		n.find(k8s.Object{"spec": k8s.Object{"providerID": c.provider}, "status": k8s.Object{"nodeInfo": k8s.Object{"systemUUID": c.uuid}}}, all, recorded)
		if n.Reason != c.reason || (n.Match != nil) != (c.key != "") || n.Match != nil && (n.Match.Key != c.key || n.guest != &all[c.guest]) {
			t.Errorf("%+v: %+v %q", c, n.Match, n.Reason)
		}
	}
}
