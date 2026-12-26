package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness"
)

// importing lets the cluster take disks to make guests from.
func importing(pve *servertest.Cluster) {
	pve.Answer("GET /storage", []any{map[string]any{"storage": "local", "type": "dir", "content": "iso,vztmpl,backup,images,rootdir,import"}})
	pve.Answer("GET /nodes/pve1/storage/local/content", []any{map[string]any{"volid": "local:import/house.qcow2", "size": 2 << 30, "content": "import", "format": "qcow2"}})
	for _, n := range []string{"101", "102", "103"} {
		for _, call := range []string{"PUT /nodes/pve1/qemu/" + n + "/config", "PUT /nodes/pve1/qemu/" + n + "/resize", "POST /nodes/pve1/qemu/" + n + "/status/start"} {
			pve.Answer(call, nil)
		}
	}
}

func finished(t *testing.T, c *Client, n int) []Deployment {
	t.Helper()
	for {
		found, err := c.Deployments(t.Context())
		if err != nil || len(found) != n || t.Context().Err() != nil {
			t.Fatalf("deployments %+v %v", found, err)
		}
		if !slices.ContainsFunc(found, Deployment.Runs) {
			return found
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestImages(t *testing.T) {
	c, pve, id := signedIn(t)
	ctx := t.Context()
	importing(pve)
	// One on the storage, so that nothing comes from the internet.
	house := OwnImage{Name: "House", Vendor: "us", Version: "1", Arch: "amd64", Format: "qcow2", Source: FromVolume, Volume: "local:import/house.qcow2", Cluster: id, Node: "pve1",
		Disk: "20G", LeastMemory: 512, Memory: 1024, LeastCores: 1, Cores: 2, OSType: "l26", Tags: "own"}
	if err := c.SaveImage(ctx, house); err != nil {
		t.Fatal(err)
	}
	all, err := c.Images(ctx)
	if err != nil || len(all) < 10 {
		t.Fatalf("images %d %v", len(all), err)
	}
	i := slices.IndexFunc(all, func(v Image) bool { return v.Own })
	if i < 0 || all[i].Name != "House" || all[i].Memory != 1024 || all[i].Disc() {
		t.Fatalf("own image %d", i)
	}
	order := Order{Cluster: id, Node: "pve1", Image: all[i].ID, Name: "fresh", Storage: "local", Start: true,
		Hardware: Hardware{Cores: 2, Sockets: 1, Memory: 1024, Disk: "20G", Bridge: "vmbr0", VLAN: new(7), Firmware: "ovmf", CPU: "host"},
		First:    FirstStart{User: "ada", Password: "secret 1", Keys: "ssh-ed25519 AAAA ada", Servers: "9.9.9.9"}}
	order.First.SetAddress("10.0.0.5/24", "10.0.0.1")
	pve.Calls()
	numbers, err := c.Deploy(ctx, NewOnce(nil), order)
	if err != nil || len(numbers) != 1 {
		t.Fatal(numbers, err)
	}
	made := finished(t, c, 1)[0]
	if made.Error != "" || made.Name != "fresh" || made.Number != numbers[0] || made.Node != "pve1" || made.Cluster != id || made.Started.IsZero() || made.Ended == nil ||
		made.Config.Hardware.Memory != 1024 || made.Config.First.User != "ada" || made.Config.First.Password != "" {
		t.Errorf("deployment %+v", made)
	}
	calls := strings.Join(pve.Calls(), "\n")
	for _, want := range []string{"import-from=local:import/house.qcow2", "bridge=vmbr0,tag=7", "ip=10.0.0.5/24,gw=10.0.0.1", "secret 1", "ssh-ed25519", "status/start", "20G", "ovmf", "9.9.9.9"} {
		if !strings.Contains(calls, want) {
			t.Errorf("%s was not sent:\n%s", want, calls)
		}
	}
	if err := c.ForgetDeployment(ctx, made.ID); err != nil {
		t.Error(err)
	}
	finished(t, c, 0)

	own, err := c.OwnImages(ctx)
	if err != nil || len(own) != 1 {
		t.Fatalf("own images %+v %v", own, err)
	}
	changed := own[0]
	changed.Name, changed.Source, changed.Address, changed.Sums, changed.Insecure = "House 2", FromAddress, "https://example.test/house.qcow2", "https://example.test/SUMS", true
	if err := c.SaveImage(ctx, changed); err != nil {
		t.Fatal(err)
	}
	if own, err = c.OwnImages(ctx); err != nil || own[0].Name != "House 2" || own[0].Address != changed.Address || own[0].Volume != "" || !own[0].Insecure || own[0].Slug != changed.Slug {
		t.Errorf("changed to %+v %v", own, err)
	}
	if err := c.DeleteImage(ctx, own[0].ID); err != nil {
		t.Fatal(err)
	}
	if own, err = c.OwnImages(ctx); err != nil || len(own) != 0 {
		t.Errorf("after the deletion %+v %v", own, err)
	}
}

func TestBlueprints(t *testing.T) {
	c, _, _ := signedIn(t)
	ctx := t.Context()
	all, err := c.Images(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := Blueprint{Name: "Web server", Description: "small", Image: all[0].ID, Public: true, Shared: true, Tags: "web",
		Hardware: Hardware{Cores: 2, Sockets: 2, Memory: 4096, Disk: "40G", Controller: "virtio-scsi-single", Card: "e1000e", Bridge: "vmbr0", VLAN: new(12), OSType: "l26", CPU: "host", Firmware: "ovmf", Board: "q35", TPM: true, Bus: "sata", Display: "qxl"},
		First:    FirstStart{User: "ada", Keys: "ssh-ed25519 AAAA", IP: "ip=dhcp", File: "local:snippets/base.yaml", Slot: "user"}}
	if err := c.SaveBlueprint(ctx, want); err != nil {
		t.Fatal(err)
	}
	found, err := c.Blueprints(ctx)
	if err != nil || len(found) != 1 {
		t.Fatalf("blueprints %+v %v", found, err)
	}
	got := found[0]
	if !got.Own || got.Grants == nil {
		t.Errorf("it is not ours: %+v", got)
	}
	want.ID, want.Own, want.Grants = got.ID, true, got.Grants
	if a, b := asJSON(want), asJSON(got); a != b {
		t.Errorf("stored\n%s\nwant\n%s", b, a)
	}
	got.Name, got.Hardware.VLAN, got.Shared = "Web", nil, false
	if err := c.SaveBlueprint(ctx, got); err != nil {
		t.Fatal(err)
	}
	if found, err = c.Blueprints(ctx); err != nil || len(found) != 1 || asJSON(found[0]) != asJSON(got) {
		t.Errorf("changed to %+v %v", found, err)
	}
	if err := c.DeleteBlueprint(ctx, got.ID); err != nil {
		t.Fatal(err)
	}
	if found, err = c.Blueprints(ctx); err != nil || len(found) != 0 {
		t.Errorf("after the deletion %+v %v", found, err)
	}
}

func asJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

func TestAddress(t *testing.T) {
	f := FirstStart{IP: "ip=10.0.0.5/24,gw=10.0.0.1,ip6=auto"}
	if a, g := f.Address(); a != "10.0.0.5/24" || g != "10.0.0.1" {
		t.Error(a, g)
	}
	f.SetAddress("", "")
	if a, g := f.Address(); f.IP != "ip=dhcp,ip6=auto" || a != "" || g != "" {
		t.Error(f.IP, a, g)
	}
}

func TestNextIDs(t *testing.T) {
	c, pve, id := signedIn(t)
	taken := 0
	pve.Answer("GET /cluster/nextid", pveReply(func(vmid string) any {
		switch vmid {
		case "":
			return "101"
		case "102":
			taken++
			return refusal("VM 102 already exists")
		}
		return vmid
	}))
	got, err := c.NextIDs(t.Context(), id, 3)
	if err != nil || !slices.Equal(got, []int{101, 103, 104}) || taken != 1 {
		t.Errorf("%v %v, asked for the taken one %d times", got, err, taken)
	}
}

func TestUpload(t *testing.T) {
	c, pve, id := signedIn(t)
	ctx, to := t.Context(), Shelf{id, "pve1", "local"}
	const task = "UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:imgcopy::root@pam!harness:"
	pve.Answer("POST /nodes/pve1/storage/local/upload", task)
	pve.Answer("GET /nodes/pve1/tasks/"+task+"/status", map[string]any{"status": "stopped", "exitstatus": "OK"})
	pve.Answer("GET /nodes/pve1/tasks/"+task+"/log", []any{})
	file := bytes.Repeat([]byte("0123456789abcdef"), (partSize+100)/16+1) // more than one part
	pve.Calls()
	last := int64(0)
	got, err := c.Upload(ctx, to, Importable, "house.qcow2", int64(len(file)), bytes.NewReader(file), func(n int64) { last = n })
	if err != nil || got != "local:import/house.qcow2" || last != int64(len(file)) {
		t.Fatalf("%q %v, sent %d", got, err, last)
	}
	sent := strings.Join(pve.Calls(), "\n")
	if !strings.Contains(sent, string(file)) || !strings.Contains(sent, `filename=\"house.qcow2\"`) || !strings.Contains(sent, `name=\"content\"\r\n\r\nimport`) {
		t.Errorf("the file did not arrive as it was, %d bytes were sent", len(sent))
	}
	// One that ends too early, and one the user stops.
	if _, err := c.Upload(ctx, to, Discs, "short.iso", 100, strings.NewReader("too short"), func(int64) {}); err == nil {
		t.Error("a file that ends too early was sent")
	}
	stopped, stop := context.WithCancel(ctx)
	if _, err := c.Upload(stopped, to, Discs, "large.iso", int64(len(file)), bytes.NewReader(file), func(int64) { stop() }); !errors.Is(err, context.Canceled) {
		t.Errorf("a stopped upload ended with %v", err)
	}
	pve.Answer("POST /nodes/pve1/storage/local/upload", refusal("wrong file extension"))
	if _, err := c.Upload(ctx, to, Discs, "x.iso", 3, strings.NewReader("abc"), func(int64) {}); err == nil || !strings.Contains(err.Error(), "wrong file extension") {
		t.Errorf("a refused file ended with %v", err)
	}
	pve.Answer("GET /access/permissions", pveReply(func(string) any {
		return map[string]any{"/": map[string]any{"Sys.Audit": 1, "Sys.Modify": 1}, "/storage/local": map[string]any{"Datastore.AllocateTemplate": 1}, "/nodes/pve1": map[string]any{}}
	}))
	pve.Answer("POST /nodes/pve1/storage/local/download-url", task)
	if _, err := c.FetchFile(ctx, to, Discs, "debian.iso", "https://example.test/debian.iso", "abc", true); err == nil {
		t.Error("a checksum of a wrong length was taken")
	}
	pve.Calls()
	if got, err := c.FetchFile(ctx, to, Discs, "debian.iso", "https://example.test/debian.iso", strings.Repeat("a", 64), true); err != nil || got != task {
		t.Errorf("%q %v", got, err)
	}
	if sent := strings.Join(pve.Calls(), "\n"); !strings.Contains(sent, `"checksum-algorithm":["sha256"]`) || !strings.Contains(sent, `"verify-certificates":["1"]`) {
		t.Errorf("sent %s", sent)
	}
}

// pveReply answers a read by what its query says about vmid.
func pveReply(f func(vmid string) any) harness.PVEReply {
	return func(form url.Values) any { return f(form.Get("vmid")) }
}

func refusal(message string) harness.PVERefusal {
	return harness.PVERefusal{Status: 400, Message: message}
}
