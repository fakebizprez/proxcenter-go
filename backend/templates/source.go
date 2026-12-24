package templates

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// location is a cluster that holds a copy of an image.
type location struct {
	Connection string `json:"connectionId"`
	Node       string `json:"node"`
	Volume     string `json:"volumeId"`
}

// copies reads the stored copies and leaves out what is not complete.
func (m image) copies() []location {
	var all []any
	if json.Unmarshal(m.Copies, &all) != nil {
		return nil
	}
	var out []location
	for _, v := range all {
		o, _ := v.(map[string]any)
		connection, _ := o["connectionId"].(string)
		node, _ := o["node"].(string)
		volume, _ := o["volumeId"].(string)
		if connection != "" && node != "" && volume != "" {
			out = append(out, location{connection, node, volume})
		}
	}
	return out
}

// on returns the image with the volume a cluster holds, or false.
func (m image) on(connection string) (image, bool) {
	if m.Connection == nil || *m.Connection == "" || *m.Connection == connection {
		return m, true
	}
	for _, l := range m.copies() {
		if l.Connection == connection {
			m.Volume, m.Connection, m.Node = &l.Volume, &l.Connection, &l.Node
			return m, true
		}
	}
	return m, false
}

// checkCopies checks the copies an owner declares: one for each cluster, none on
// the cluster of the image itself, and each like the image.
func checkCopies(c *api.Call, m image) error {
	seen := []string{*m.Connection}
	for _, l := range m.copies() {
		if slices.Contains(seen, l.Connection) {
			return api.Refuse(http.StatusBadRequest, "Each cluster can hold only one copy of the image.")
		}
		seen = append(seen, l.Connection)
		one, _ := m.on(l.Connection)
		if _, err := checkVolume(c, one, nil, false); err != nil {
			return err
		}
	}
	return nil
}

var volumeForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}:[A-Za-z0-9_./+@ ()-]+$`)

var noAccess = api.Refuse(http.StatusForbidden, "Source volume not accessible.")

// checkVolume checks that the caller may use the volume behind an image, and
// that it is there, and returns its size. target is the place of a deployment,
// or nil. published means the provider gave this very image to the tenant, so it
// may be outside its vDCs.
func checkVolume(c *api.Call, m image, target *location, published bool) (mib float64, err error) {
	if m.Connection == nil || *m.Connection == "" || m.Node == nil || *m.Node == "" {
		return 0, api.Refuse(http.StatusConflict, "Edit this image and select its source cluster and node before using it.")
	}
	connection, node := *m.Connection, *m.Node
	if m.Volume == nil || !volumeForm.MatchString(*m.Volume) {
		return 0, api.Refuse(http.StatusBadRequest, "Invalid source volume ID.")
	}
	storage, name, _ := strings.Cut(*m.Volume, ":")
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return 0, api.Refuse(http.StatusBadRequest, "Invalid source volume ID.")
		}
	}
	if target != nil && target.Connection != connection {
		return 0, api.Refuse(http.StatusBadRequest, "This image belongs to another cluster. Select its source cluster for deployment.")
	}
	infra, err := c.Infra()
	if err != nil {
		return 0, err
	}
	scope, limited := infra.Mask()
	if !published && (infra.Kind == tenant.MSP && !infra.Owned.Has(connection) ||
		limited && !(scope.Has(connection) && scope.On(connection).Nodes.Has(node) && scope.On(connection).Storages.Has(storage))) {
		return 0, noAccess
	}
	conn, err := c.PVE(connection)
	if errors.Is(err, proxmox.ErrNotFound) {
		return 0, api.Refuse(http.StatusNotFound, "Source cluster not found.")
	}
	if err != nil {
		return 0, err
	}
	if target != nil && target.Node != node {
		config, err := proxmox.Get[loose.Object](c.Context(), c.Proxmox, conn, "/storage/"+proxmox.Escape(storage))
		if err != nil {
			return 0, err
		}
		nodes := config.String("nodes")
		if !sharedStorage(config) || nodes != "" && !slices.Contains(strings.Split(nodes, ","), target.Node) {
			return 0, api.Refuse(http.StatusBadRequest, "This image is not reachable from the target node. Deploy it on its source node.")
		}
		node = target.Node
	}
	raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Path: "/nodes/" + proxmox.Escape(node) + "/storage/" + proxmox.Escape(storage) + "/content", Timeout: 30 * time.Second})
	if err != nil {
		return 0, err
	}
	var content []loose.Object
	_ = json.Unmarshal(raw, &content) // an answer of another form holds no volume
	i := slices.IndexFunc(content, func(v loose.Object) bool { return v["volid"] == *m.Volume })
	if i < 0 {
		return 0, noAccess
	}
	bytes, _ := loose.Numeric(content[i]["size"])
	mib = bytes / (1 << 20)
	kind := content[i].String("content")
	if m.Format == "iso" && kind != "iso" || m.Format != "iso" && kind != "images" && kind != "import" {
		return 0, api.Refuse(http.StatusBadRequest, "Source volume does not match the image format.")
	}
	if published {
		return mib, nil
	}
	if limited && scope.On(connection).LibraryOnly(storage) && kind != "iso" {
		return 0, api.Refuse(http.StatusForbidden, "An ISO library cannot be used as a source of VM disks.")
	}
	if kind == "images" {
		return mib, checkDisk(c, conn, connection, content[i]["vmid"], scope, limited)
	}
	if !limited {
		return mib, nil
	}
	mine, all, err := c.Tenants.Slugs(c.Context(), c.Caller.Tenant)
	if err != nil {
		return 0, err
	}
	on := scope.On(connection)
	owner, uploaded := tenant.FileOwner(*m.Volume, all)
	if owner != "" && owner == mine || !uploaded && (kind == "iso" && on.Libraries.Has(storage) || on.Writable.Has(storage)) {
		return mib, nil
	}
	return 0, noAccess
}

// checkDisk checks that the caller may clone the guest a disk belongs to.
func checkDisk(c *api.Call, conn proxmox.Connection, connection string, vmid any, scope *tenant.Scope, limited bool) error {
	id, ok := loose.Whole(vmid)
	if !ok || id <= 0 {
		return noAccess
	}
	guests, err := proxmox.Get[[]loose.Object](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		return err
	}
	for _, g := range guests {
		if n, _ := loose.Whole(g["vmid"]); n != id || g["type"] != "qemu" {
			continue
		}
		node := g.String("node")
		if limited && !scope.On(connection).ShowsGuest(node, g.String("pool")) {
			return noAccess
		}
		err := c.Can("vm.clone", authz.VM(connection, node, "qemu", strconv.Itoa(id)))
		var refused *api.Refusal
		if errors.As(err, &refused) {
			return api.Refuse(http.StatusForbidden, "Cloning this source VM is not permitted.")
		}
		return err
	}
	return noAccess
}

var sharedTypes = []string{"rbd", "cephfs", "nfs", "cifs", "glusterfs", "iscsi", "iscsidirect", "zfs", "pbs"}

func sharedStorage(config loose.Object) bool {
	return loose.Truthy(config["shared"]) || slices.Contains(sharedTypes, config.String("type"))
}
