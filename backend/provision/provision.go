// Package provision makes guests and changes what they are: creation, clone,
// restore, configuration, and moving and growing disks. Ported from
// legacy/frontend/src/app/api/v1/connections/[id]/guests/[type]/[node]/route.ts,
// its clone, config, disk/move and disk/resize routes, and
// connections/[id]/nodes/[node]/restore.
//
// What a tenant may ask for is checked here: the storages, networks, processors
// and limits of its virtual datacenter. Package quota keeps the limits.
//
// Intended differences from Node:
//
//   - A restore into a virtual datacenter counts processors, memory, disks and
//     the guest against its limits, not only graphics cards. The guest it
//     replaces is taken off.
//   - Limits count changes of a guest and of a disk from the check until Proxmox
//     is done, so changes that arrive together cannot pass one.
//   - A size or a number that cannot be read is refused where a limit depends on
//     it. Node counts it as nothing.
//   - A clone may only go to a node of the virtual datacenter.
//   - A clone whose disks could not get the speed limits of their storage policy
//     says so in its state. Node reports it as done.
//   - When Proxmox gives no answer to a creation, or a proxy answers instead, the
//     addresses of the guest stay reserved, because the guest may exist.
//   - A restore without a storage puts every disk back where it was, so each of
//     those storages must be one the tenant may write. Node checks none.
//   - A user who may create guests only in some pools or for some tags may use
//     the pools where they hold that right. Node also accepts pools they may only
//     look at.
//   - Lookups that fail refuse the request, such as the pool of a restored guest.
//   - A change of a configuration may name in "seen" the digest its caller saw. It
//     is refused once the configuration is another one. Node looks at "digest", and
//     only for a disc.
//   - Reading a configuration also names what a guest uses only until its next start,
//     in "pendingDelete". Node says nothing of that.
package provision

import (
	"cmp"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

const (
	hardware = "vm.config.hardware"
	newPath  = "/api/v1/connections/{id}/guests/{type}/{node}"
	onePath  = newPath + "/{vmid}"
)

var unverifiable = quota.Unverifiable

// Register adds the routes.
func Register(k *api.Kit) {
	logged := func(action string) *audit.Route {
		return &audit.Route{Category: "vms", ResourceType: "guest", ResourceTypeParam: "type", ResourceParam: "vmid", Action: action}
	}
	var p progress
	k.Path(newPath, map[string]api.Route{"POST": {Do: create, Token: "vm-create", Audit: &audit.Route{
		Category: "vms", Action: "create", ResourceType: "guest", ResourceTypeParam: "type", ResourceBodyField: "vmid", ResourceNameBodyField: "name",
	}, Once: &once.Route{Right: "vm.create", Makes: func(r *http.Request, body loose.Object) once.Thing {
		return newGuest(r, body["vmid"], cmp.Or(body.String("name"), body.String("hostname")), r.PathValue("node"))
	}}}})
	k.Path(onePath+"/clone", map[string]api.Route{"POST": {Do: p.clone, Token: "vm-clone", Audit: logged("clone"),
		Once: &once.Route{Right: "vm.clone", Makes: func(r *http.Request, body loose.Object) once.Thing {
			return newGuest(r, body["newid"], body.String("name"), cmp.Or(body.String("target"), r.PathValue("node")))
		}}}})
	k.Path(onePath+"/config", map[string]api.Route{
		"GET": {Do: p.show, Token: "vm-config-get"},
		"PUT": {Do: change, Token: "vm-config-update", Audit: logged("")},
	})
	k.Path(onePath+"/disk/move", map[string]api.Route{"POST": {Do: moveDisk, Token: "vm-disk-move", Audit: logged("")}})
	k.Path(onePath+"/disk/resize", map[string]api.Route{"POST": {Do: growDisk, Token: "vm-disk-resize", Audit: logged("")}})
	k.Path("/api/v1/connections/{id}/nodes/{node}/restore", map[string]api.Route{"POST": {Do: restore, Token: "vm-restore", Audit: &audit.Route{
		Category: "backups", Action: "restore", ResourceType: "node", ResourceParam: "node",
	}, Once: &once.Route{Right: "backup.restore", Makes: func(r *http.Request, body loose.Object) once.Thing {
		return newGuest(r, body["vmid"], body.String("name"), r.PathValue("node"))
	}}}})
}

// newGuest is what a request is about that makes a guest.
func newGuest(r *http.Request, vmid any, name, node string) once.Thing {
	return once.Thing{Kind: "guest", ID: loose.Text(vmid), Name: name, Connection: r.PathValue("id"), Node: node}
}

type object = map[string]any

// guest is a guest on a connection that is open.
type guest struct {
	conn             proxmox.Connection
	kind, node, vmid string
}

func nodePath(node, rest string) string { return "/nodes/" + proxmox.Escape(node) + rest }

// path is where Proxmox keeps the guest. rest starts with a slash.
func (g guest) path(rest string) string {
	return nodePath(g.node, "/"+g.kind+"/"+proxmox.Escape(g.vmid)+rest)
}

// walled is the guest as walls know it.
func (g guest) walled() walls.Guest {
	vmid, _ := strconv.Atoi(g.vmid) // CheckGuestPath has seen it
	return walls.Guest{Conn: g.conn, Kind: g.kind, Node: g.node, VMID: vmid}
}

func (g guest) config(c *api.Call) (object, error) {
	return proxmox.Get[object](c.Context(), c.Proxmox, g.conn, g.path("/config"))
}

// open loads the connection of the guest of a path, and refuses one outside the
// virtual datacenters of the caller. The permission must be checked first.
func open(c *api.Call, mayHaveMoved bool) (guest, error) {
	g := guest{kind: c.Param("type"), node: c.Param("node"), vmid: c.Param("vmid")}
	if err := tenant.CheckGuestPath(g.kind, g.node, g.vmid); err != nil {
		return g, err
	}
	var err error
	if g.conn, err = c.PVE(c.Param("id")); err != nil {
		return g, err
	}
	return g, g.inside(c, mayHaveMoved)
}

func (g guest) inside(c *api.Call, mayHaveMoved bool) error {
	return c.Tenants.CheckGuests(c.Context(), c.Clusters(), c.Caller.Tenant, tenant.GuestCheck{
		Connection: g.conn.ID, Type: g.kind, Node: g.node, VMIDs: []string{g.vmid}, AllowMoved: mayHaveMoved,
	})
}

func onPath(c *api.Call) authz.Resource {
	return authz.VM(c.Param("id"), c.Param("node"), c.Param("type"), c.Param("vmid"))
}

// record writes the audit row of a change to a guest.
func (g guest) record(c *api.Call, action string, details object) error {
	category := "vms"
	if g.kind == "lxc" {
		category = "containers"
	}
	details["node"], details["connectionId"] = g.node, g.conn.ID
	_, err := c.Audit.Record(c.Context(), audit.Entry{Action: action, Category: category, ResourceType: g.kind, ResourceID: g.vmid, Details: details})
	return err
}

// may tells a refusal from a check that failed.
func may(c *api.Call, permission string, on authz.Resource) (bool, error) {
	err := c.Can(permission, on)
	var refused *api.Refusal
	var token *apitoken.Refusal
	if errors.As(err, &refused) || errors.As(err, &token) && token.Status == http.StatusForbidden {
		return false, nil
	}
	return err == nil, err
}

// cluster returns the part of a cluster that a tenant with virtual datacenters
// has, or nil for the provider and for a tenant with its own clusters.
func cluster(c *api.Call, connection string) (*tenant.Cluster, error) {
	infra, err := c.Infra()
	if err != nil || infra.Kind != tenant.IaaS {
		return nil, err
	}
	return infra.VDC.On(connection), nil
}

// checkTarget refuses a storage that a tenant may not write to. message says so
// for one it cannot even see.
func checkTarget(mine *tenant.Cluster, storage, message string) error {
	switch {
	case mine.Writable.Has(storage):
		return nil
	case mine.Storages.Has(storage):
		return tenant.ReadOnlyLibrary(storage)
	}
	return forbidden(message)
}

// CheckNode refuses a node that cannot take a guest now. A tenant does not
// choose the node, so the answer names none.
func CheckNode(c *api.Call, conn proxmox.Connection, node string) error {
	rows, err := proxmox.Get[[]struct{ Node, Status, HAState string }](c.Context(), c.Proxmox, conn, "/cluster/resources?type=node")
	if err != nil {
		c.Log.Warn("cannot read the nodes of a cluster", "connection", conn.ID, "error", err)
	}
	for _, r := range rows {
		if err == nil && r.Node == node && r.Status == "online" && r.HAState != "maintenance" {
			return nil
		}
	}
	return NoNode
}

// NoNode refuses a new guest while no node can take it.
var NoNode = &api.Refusal{Status: http.StatusServiceUnavailable, Body: object{
	"error": "No host of this virtual datacenter can take a new guest right now. Please retry in a moment.", "code": "VDC_PLACEMENT_UNAVAILABLE",
}}

var leadingNumber = regexp.MustCompile(`^\s*[+-]?[0-9]+`)

// count reads a number of processors as parseInt does. A value that is missing
// or empty is otherwise.
func count(v any, otherwise float64) float64 {
	if !loose.Truthy(v) {
		return otherwise
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(leadingNumber.FindString(text(v))), 64)
	if err != nil {
		return math.NaN()
	}
	return n
}

// VCPUs returns the processors a configuration gives a guest.
func VCPUs(config object) float64 { return count(config["cores"], 1) * count(config["sockets"], 1) }

// processors returns what a guest on a node counts against the limit of a
// virtual datacenter. A container without cores may use all of the node, and
// Proxmox lists it so.
func processors(c *api.Call, d *quota.Datacenter, conn proxmox.Connection, node, kind string, config object) (float64, error) {
	if kind != "lxc" || loose.Truthy(config["cores"]) || !d.CountsVCPUs() {
		return VCPUs(config), nil
	}
	if limit, ok := loose.Numeric(config["cpulimit"]); ok && limit > 0 {
		return limit, nil
	}
	status, err := proxmox.Get[struct {
		CPU struct{ CPUs any } `json:"cpuinfo"`
	}](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(node)+"/status")
	all, ok := loose.Numeric(status.CPU.CPUs)
	if err != nil || !ok || all <= 0 {
		c.Log.Warn("cannot read the processors of a node", "connection", conn.ID, "node", node, "error", err)
		return 0, quota.Unverifiable
	}
	return all, nil
}

// memory reads the memory of a configuration, such as "4096" or
// "current=2048,hugepages=1". extras are the parts besides the size.
func memory(v any) (mb float64, extras []string) {
	mb = math.NaN()
	if n, ok := v.(float64); ok {
		return n, nil
	}
	line, _ := v.(string)
	for part := range strings.SplitSeq(line, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		key, value, named := strings.Cut(part, "=")
		if named && key != "current" {
			extras = append(extras, part)
			continue
		}
		if !named {
			value = part
		}
		mb = math.NaN()
		if n, ok := loose.Numeric(value); ok {
			mb = n
		}
	}
	return mb, extras
}

// Memory returns the MiB a configuration gives a guest.
func Memory(config object) float64 {
	if !loose.Truthy(config["memory"]) {
		return 512
	}
	mb, _ := memory(config["memory"])
	return mb
}

// sizes returns the MiB of the disks of a configuration by their storage. A
// disk without a size is an error, because a limit depends on it. A disc in a
// drive counts with a size, as in Node.
func sizes(config object, kind string) (*growth, error) {
	g := &growth{}
	for key, v := range config {
		if kind == "lxc" && !volumeDisk.MatchString(key) || kind != "lxc" && !dataDisk.MatchString(key) {
			continue
		}
		d, problem := parseDrive(text(v))
		if problem != "" || d.storage == "" {
			continue
		}
		mb := mib(d.option("size"))
		if mb <= 0 && d.option("media") != "cdrom" {
			return nil, unverifiable
		}
		if mb > 0 {
			g.add(d.storage, mb)
		}
	}
	return g, nil
}

// onto returns the same room on one storage.
func (g *growth) onto(storage string) *growth {
	if storage == "" || g.all == 0 {
		return g
	}
	return &growth{all: g.all, on: map[string]float64{storage: g.all}}
}

// taskOf reads the task id in an answer of Proxmox, "" when there is none.
func taskOf(raw json.RawMessage) string {
	var id string
	_ = json.Unmarshal(raw, &id)
	return id
}

func post(c *api.Call, conn proxmox.Connection, path string, body any) (json.RawMessage, error) {
	return c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: http.MethodPost, Path: path, Body: body})
}

type started struct {
	Success bool            `json:"success"`
	Data    json.RawMessage `json:"data"`
	Message string          `json:"message"`
}
