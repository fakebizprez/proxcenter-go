// Package nodes has the routes about one node of a cluster, except those of
// Ceph: its state, services, network, disks, storages and their content,
// uploads, replication, updates, backups and maintenance.
//
// Restoring a backup and opening a shell are not here. Both hand something to
// Node through its memory.
package nodes

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Row is a JSON object.
type Row = tenant.Row

const connections = "/api/v1/connections/{id}/nodes"

// Register adds the routes.
func Register(k *api.Kit) {
	const node = connections + "/{node}"
	path := func(path string, methods map[string]api.Route) { k.Path(path, methods) }
	row := func(category, action string) *audit.Route {
		return &audit.Route{Category: category, Action: action, ResourceType: "node", ResourceParam: "node"}
	}
	read := func(permission string, do func(*request) error) map[string]api.Route {
		return map[string]api.Route{"GET": {Do: onNode(permission, do)}}
	}

	list := &nodeLists{kept: map[string]nodeList{}}
	path(connections, map[string]api.Route{"GET": {Do: list.show}})
	path(connections+"/trends", map[string]api.Route{"POST": {Do: onConnection("node.view", trends), NoAudit: "Metrics query (POST for a large body)"}})

	path(node+"/status", map[string]api.Route{
		"GET":  {Do: status},
		"POST": {Do: onNode("node.manage", power), Audit: row("nodes", "execute")},
	})
	path(node+"/apt", map[string]api.Route{
		"GET":  {Do: onNode("node.view", packages)},
		"POST": {Do: onNode("node.manage", refreshPackages), Audit: row("nodes", "sync")},
	})
	path(node+"/apt/repositories", read("node.view", repositories))
	path(node+"/apt/upgrade", map[string]api.Route{"POST": {Do: onNode("node.manage", upgradeTerminal), Audit: row("nodes", "console.open")}})
	path(node+"/updates", read("node.view", updates))
	path(node+"/report", read("node.view", report))
	path(node+"/syslog", read("node.view", syslog))
	path(node+"/disks", read("node.view", disks))
	path(node+"/hardware/pci", read("node.view", hardware("pci")))
	path(node+"/hardware/usb", read("node.view", hardware("usb")))
	path(node+"/notes", map[string]api.Route{
		"GET": {Do: onNode("node.view", notes)},
		"PUT": {Do: onNode("node.manage", writeNotes), Audit: row("nodes", "")},
	})
	path(node+"/system", map[string]api.Route{
		"GET": {Do: onNode("node.view", system)},
		"PUT": {Do: onNode("node.manage", changeSystem), Audit: row("nodes", "")},
	})
	path(node+"/subscription", map[string]api.Route{
		"GET":    {Do: onNode("node.view", subscription)},
		"POST":   {Do: onNode("node.manage", checkSubscription), Audit: row("nodes", "")},
		"PUT":    {Do: onNode("node.manage", setSubscription), Audit: row("nodes", "")},
		"DELETE": {Do: onNode("node.manage", deleteSubscription), Audit: row("nodes", "")},
	})
	path(node+"/network", map[string]api.Route{
		"GET":    {Do: onNode("node.network", interfaces), Token: "node-network-list"},
		"POST":   {Do: onNode("node.network", addInterface), Token: "node-network-create", Audit: row("nodes", "")},
		"PUT":    {Do: onNode("node.network", networkAction("PUT")), Token: "node-network-apply", Audit: row("nodes", "")},
		"DELETE": {Do: onNode("node.network", networkAction("DELETE")), Token: "node-network-revert", Audit: row("nodes", "")},
	})
	card := &audit.Route{Category: "nodes", ResourceType: "network", ResourceParam: "iface"}
	path(node+"/network/{iface}", map[string]api.Route{
		"GET":    {Do: onNode("node.network", readInterface), Token: "node-iface-get"},
		"PUT":    {Do: onNode("node.network", changeInterface), Token: "node-iface-update", Audit: card},
		"DELETE": {Do: onNode("node.network", deleteInterface), Token: "node-iface-delete", Audit: card},
	})

	job := func(action string) *audit.Route {
		return &audit.Route{Category: "replication", Action: action, ResourceType: "replication", ResourceParam: "jobId"}
	}
	path(node+"/replication", map[string]api.Route{
		"GET":    {Do: onNode("node.view", replication)},
		"POST":   {Do: onNode("node.manage", addReplication), Audit: row("replication", "")},
		"PUT":    {Do: onNode("node.manage", changeReplication), Audit: row("replication", "")},
		"DELETE": {Do: onNode("node.manage", deleteReplication), Audit: row("replication", "")},
	})
	path(node+"/replication/{jobId}", map[string]api.Route{
		"GET":    {Do: onNode("node.view", replicationLog)},
		"POST":   {Do: onNode("node.manage", runReplication), Audit: job("")},
		"DELETE": {Do: onNode("node.manage", deleteReplicationJob), Audit: job("")},
	})
	path(node+"/replication/{jobId}/schedule_now", map[string]api.Route{"POST": {Do: onNode("node.manage", runReplication), Audit: job("sync")}})

	path(node+"/local-vms", map[string]api.Route{"GET": {Do: onConnection("vm.view", localGuests)}})
	path(node+"/machines", map[string]api.Route{"GET": {Do: machines}})
	path(node+"/cpu-models", map[string]api.Route{"GET": {Do: cpuModels}})
	path(node+"/vzdump", map[string]api.Route{"POST": {Do: backUp, Token: "vm-backup-now", Audit: row("backups", "backup")}})

	path(node+"/maintenance", map[string]api.Route{
		"GET":    {Do: func(c *api.Call) error { return lost(onNode("node.view", maintenance)(c)) }},
		"POST":   {Do: setMaintenance(true), Audit: row("nodes", "maintenance")},
		"DELETE": {Do: setMaintenance(false), Audit: row("nodes", "maintenance")},
	})
	path(node+"/upgrade", map[string]api.Route{
		"GET":  {Do: onNode("node.view", upgradeState)},
		"POST": {Do: onNode("node.manage", upgrade), Audit: row("nodes", "upgrade")},
	})
	path(node+"/upgrade/reboot", map[string]api.Route{"POST": {Do: onNode("node.manage", reboot), Audit: row("nodes", "reboot")}})
	path(node+"/check-sshfs", read("vm.migrate", checkSSHFS))
	path(node+"/sensors", map[string]api.Route{"GET": {Do: (&sensorCache{kept: map[string]sensorReading{}}).show}})

	scans := &scanLocks{until: map[string]time.Time{}}
	path(node+"/san-luns", map[string]api.Route{"GET": {Do: sanLUNs, Token: "storage-san-luns"}})
	path(node+"/storage-scan", map[string]api.Route{"POST": {Do: scans.scan, Token: "storage-scan",
		NoAudit: "Storage target scan before adding a storage, read-only (its body may carry a CIFS password)"}})
	path(node+"/storages", map[string]api.Route{"GET": {Do: storages}})
	path(node+"/aplinfo", map[string]api.Route{
		"GET":  {Do: templates, Token: "aplinfo-list"},
		"POST": {Do: downloadTemplate, Token: "aplinfo-download", Audit: row("storage", "")},
	})
	const storage = node + "/storage/{storage}"
	imports := &audit.Route{Category: "storage", Action: "import", ResourceType: "storage", ResourceParam: "storage"}
	path(storage+"/content", map[string]api.Route{"GET": {Do: content}})
	path(storage+"/content/{volid}", map[string]api.Route{"DELETE": {Do: deleteContent, Token: "storage-content-delete",
		Audit: &audit.Route{Category: "storage", ResourceType: "content", ResourceParam: "volid"}}})
	path(storage+"/download-url", map[string]api.Route{"POST": {Do: downloadURL, Token: "storage-download-url", Audit: imports}})
	path(storage+"/oci-pull", map[string]api.Route{"POST": {Do: pullImage, Token: "storage-oci-pull", Audit: imports}})
	path(storage+"/oci-tags", map[string]api.Route{"GET": {Do: imageTags, Token: "storage-oci-tags"}})

	files := newUploads()
	path(storage+"/upload", map[string]api.Route{
		"POST":   {Do: files.receive, Audit: imports},
		"DELETE": {Do: files.stop, Audit: imports},
	})
	path("/api/v1/upload-progress/{uploadId}", map[string]api.Route{"GET": {Do: files.show}})
}

// request is a call about a node whose connection is loaded.
type request struct {
	*api.Call
	conn     proxmox.Connection
	id, node string
}

// open loads the connection. The permission must be checked before.
func open(c *api.Call) (*request, error) {
	conn, err := c.PVE(c.Param("id"))
	return &request{c, conn, c.Param("id"), c.Param("node")}, err
}

// onNode is for what belongs to the owner of the cluster and needs a permission
// on the node.
func onNode(permission string, do func(*request) error) func(*api.Call) error {
	return owned(permission, func(c *api.Call) authz.Resource { return authz.Node(c.Param("id"), c.Param("node")) }, do)
}

// onConnection is onNode for a permission on the whole connection.
func onConnection(permission string, do func(*request) error) func(*api.Call) error {
	return owned(permission, func(c *api.Call) authz.Resource { return authz.Connection(c.Param("id")) }, do)
}

func owned(permission string, on func(*api.Call) authz.Resource, do func(*request) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.NotIaaS(); err != nil {
			return err
		}
		if err := c.Can(permission, on(c)); err != nil {
			return err
		}
		r, err := open(c)
		if err != nil {
			return err
		}
		return do(r)
	}
}

// at is a path below the node.
func (r *request) at(path string) string { return "/nodes/" + proxmox.Escape(r.node) + path }

// get reads a path of Proxmox. No data gives nil.
func (r *request) get(path string) (any, error) { return fetch[any](r, proxmox.Request{Path: path}) }

func fetch[T any](r *request, q proxmox.Request) (T, error) {
	var out T
	data, err := r.Proxmox.PVE(r.Context(), r.conn, q)
	if err != nil || data == nil {
		return out, err
	}
	err = json.Unmarshal(data, &out)
	return out, err
}

// send makes one change in Proxmox.
func (r *request) send(method, path string, body any) (any, error) {
	return fetch[any](r, proxmox.Request{Method: method, Path: path, Body: body})
}

type data struct {
	Data any `json:"data"`
}

type done struct {
	Success bool `json:"success"`
}

func (r *request) data(v any) error { return r.JSON(http.StatusOK, data{v}) }

// succeed answers a change that has nothing to show.
func succeed(c *api.Call, err error) error {
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, done{true})
}

// words returns the text of an error of Proxmox, and ok false for an error the
// caller must not read.
func words(err error) (text string, ok bool) {
	var (
		status  *proxmox.StatusError
		connect *proxmox.ConnError
	)
	if errors.As(err, &status) || errors.As(err, &connect) || errors.Is(err, proxmox.ErrNotFound) {
		return err.Error(), true
	}
	return "", false
}

// beside answers an error of Proxmox with empty data beside it, for a page that
// reads the data without a look at the status.
func beside(err error, empty any) error {
	text, ok := words(err)
	if !ok {
		return err
	}
	return &api.Refusal{Status: http.StatusInternalServerError, Body: map[string]any{"error": text, "data": empty}}
}

// refused reports whether an error is a permission that is missing, so that
// another right may still let the caller in.
func refused(err error) bool {
	var r *api.Refusal
	return errors.As(err, &r) && r.Status == http.StatusForbidden
}

// body reads a JSON body for a route that fails without one.
func body(c *api.Call) (loose.Object, error) {
	o, err := loose.Read(c.R.Body)
	if err != nil {
		return nil, api.Refuse(http.StatusInternalServerError, "The request body is not valid JSON")
	}
	return o, nil
}

// anyBody reads a JSON body, and takes an empty object for a broken one.
func anyBody(c *api.Call) loose.Object {
	o, err := loose.Read(c.R.Body)
	if err != nil {
		return loose.Object{}
	}
	return o
}

// list returns the elements of a list, and none for anything else.
func list(v any) []any {
	l, _ := v.([]any)
	if l == nil {
		l = []any{}
	}
	return l
}

// rows returns the objects of a list.
func rows(v any) []Row {
	out := []Row{}
	for _, e := range list(v) {
		if row, ok := e.(Row); ok {
			out = append(out, row)
		}
	}
	return out
}

// pick copies the fields a row has. "new=old" renames one.
func pick(row Row, fields ...string) Row {
	out := Row{}
	for _, f := range fields {
		to, from, renamed := strings.Cut(f, "=")
		if !renamed {
			from = to
		}
		if v, ok := row[from]; ok {
			out[to] = v
		}
	}
	return out
}

// or returns the first value JavaScript takes for true, or the last one.
func or(values ...any) any {
	for _, v := range values {
		if loose.Truthy(v) {
			return v
		}
	}
	return values[len(values)-1]
}

// text is String(value) of JavaScript.
func text(v any) string {
	switch v := v.(type) {
	case nil:
		return "null"
	case []any:
		parts := make([]string, len(v))
		for i, e := range v {
			if e != nil {
				parts[i] = text(e)
			}
		}
		return strings.Join(parts, ",")
	case Row:
		return "[object Object]"
	}
	return loose.Text(v)
}

// field is text for a field that may be absent.
func field(o loose.Object, key string) string {
	if !o.Has(key) {
		return "undefined"
	}
	return text(o[key])
}
