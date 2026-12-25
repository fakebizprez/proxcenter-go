package client

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness"
)

func TestStorageOfServer(t *testing.T) {
	c, pve, cluster := signedIn(t)
	ctx := t.Context()
	vault := servertest.NewBackup(t)
	if _, err := Send[any](ctx, c, http.MethodPost, "/api/v1/connections", vault.Connection()); err != nil {
		t.Fatal(err)
	}
	inv, err := c.Inventory(ctx, true)
	if err != nil || len(inv.Backups) != 1 || len(inv.Backups[0].Datastores) == 0 {
		t.Fatalf("%+v %v", inv, err)
	}
	var added url.Values
	pve.Answer("POST /storage", harness.PVEReply(func(form url.Values) any { added = form; return map[string]any{"storage": "offsite"} }))
	pve.Answer("GET /storage/offsite", harness.PVERefusal{Status: 500, Message: "storage 'offsite' does not exist"})
	if err := c.AttachServer(ctx, cluster, "offsite", inv.Backups[0].ID, inv.Backups[0].Datastores[0].Name, "", nil); err != nil {
		t.Fatal(err)
	}
	if added.Get("type") != "pbs" || added.Get("datastore") != inv.Backups[0].Datastores[0].Name || added.Get("password") == "" || !strings.Contains(added.Get("username"), "!") {
		t.Errorf("added %v", added)
	}
}

func TestImagesOfRegistry(t *testing.T) {
	c, pve, cluster := signedIn(t)
	ctx, at := t.Context(), Shelf{Cluster: cluster, Node: "pve1", Storage: "local"}
	pulled := ""
	pve.Answer("GET /nodes/pve1/query-oci-repo-tags", []any{"latest", "1.29"})
	pve.Answer("POST /nodes/pve1/storage/local/oci-registry-pull", harness.PVEReply(func(form url.Values) any { pulled = form.Get("reference"); return "UPID:x" }))
	if tags, err := c.ImageTags(ctx, at, "nginx"); err != nil || !slices.Equal(tags, []string{"latest", "1.29"}) {
		t.Errorf("%q %v", tags, err)
	}
	if task, err := c.PullImage(ctx, at, "nginx:1.29"); err != nil || task != "UPID:x" || pulled != "nginx:1.29" {
		t.Errorf("%q %q %v", task, pulled, err)
	}
}

// A disk is only deleted when it is known that no guest has it.
func TestDiskOfGuest(t *testing.T) {
	c, pve, cluster := signedIn(t)
	ctx, at := t.Context(), Shelf{Cluster: cluster, Node: "pve1", Storage: "local"}
	orphan := Volume{ID: "local:555/vm-555-disk-0.raw", Kind: Disks, VMID: "555"}
	pve.Answer("DELETE /nodes/pve1/storage/local/content/local:555/vm-555-disk-0.raw", nil)
	pve.Answer("DELETE /nodes/pve1/storage/local/content/local:200/vm-200-disk-0.raw", nil)
	if err := c.DeleteVolume(ctx, at, Volume{ID: "local:200/vm-200-disk-0.raw", Kind: Roots, VMID: "200"}); err == nil || !strings.Contains(err.Error(), "dns") {
		t.Errorf("the disk of a guest: %v", err)
	}
	pve.Break(harness.Down)
	if err := c.DeleteVolume(ctx, at, orphan); err == nil || !strings.Contains(err.Error(), "not known") {
		t.Errorf("a cluster that does not answer: %v", err)
	}
	pve.Break(harness.Healthy)
	if err := c.DeleteVolume(ctx, at, orphan); err != nil {
		t.Error(err)
	}
}
