package provision

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

var (
	anyDisk     = regexp.MustCompile(`^(?:(?:scsi|sata|virtio|ide|efidisk|tpmstate|mp)[0-9]+|rootfs)$`)
	cdrom       = regexp.MustCompile(`(?:^|,)media=cdrom(?:,|$)`)
	sharedTypes = []string{"rbd", "cephfs", "nfs", "cifs", "glusterfs", "iscsi", "iscsidirect", "zfs", "pbs"}
)

// CheckHA refuses to put a new guest under high availability unless the caller
// may manage it on the connection and every disk is on a shared storage. A guest
// on a local one cannot start on another node.
func CheckHA(c *api.Call, conn proxmox.Connection, storages func() ([]string, error)) error {
	if err := c.Can("node.manage", authz.Connection(conn.ID)); err != nil {
		return err
	}
	if err := c.ProviderOnly(); err != nil {
		return err
	}
	names, err := storages()
	if err != nil {
		return err
	}
	for _, name := range names {
		config, err := proxmox.Get[map[string]any](c.Context(), c.Proxmox, conn, "/storage/"+proxmox.Escape(name))
		kind, _ := config["type"].(string)
		if err != nil || !loose.Truthy(config["shared"]) && !slices.Contains(sharedTypes, kind) {
			return api.Refuse(http.StatusBadRequest, "High availability needs every disk on shared storage.")
		}
	}
	return nil
}

// storagesOf returns the storages with the disks of a guest.
func storagesOf(config map[string]any) (names []string) {
	for key, v := range config {
		line, ok := v.(string)
		if !ok || !anyDisk.MatchString(key) || cdrom.MatchString(line) {
			continue
		}
		volume, _, _ := strings.Cut(line, ",")
		if storage, _, ok := strings.Cut(volume, ":"); ok && storage != "" && !slices.Contains(names, storage) {
			names = append(names, storage)
		}
	}
	slices.Sort(names)
	return names
}

// AddHA puts a guest under high availability. state is "started" or "stopped".
func AddHA(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, kind, vmid, state string) error {
	id := "vm:" + vmid
	if kind == "lxc" {
		id = "ct:" + vmid
	}
	_, err := client.PVE(ctx, conn, proxmox.Request{Method: http.MethodPost, Path: "/cluster/ha/resources", Body: proxmox.Form{{"sid", id}, {"state", state}}})
	return err
}
