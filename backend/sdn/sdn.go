// Package sdn has the software defined network of a whole cluster: its zones,
// networks and subnets, and what else Proxmox knows about it. The networks of
// virtual datacenters are in backend/vdcnet.
//
// A change is only staged in Proxmox. It reaches the nodes when it is applied.
package sdn

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodes"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Row is a JSON object.
type Row = tenant.Row

// Register adds the routes.
func Register(k *api.Kit) {
	const path = "/api/v1/connections/{id}/sdn"
	row := func(kind, param, field string) *audit.Route {
		return &audit.Route{Category: "sdn", ResourceType: kind, ResourceParam: param, ResourceBodyField: field}
	}
	get := func(below string, do func(*request) error) {
		k.Path(path+below, map[string]api.Route{"GET": {Do: reader(do)}})
	}
	k.Path(path+"/apply", map[string]api.Route{"POST": {Do: apply, Token: "sdn-apply", Audit: &audit.Route{Category: "sdn", Action: "apply", ResourceType: "sdn", ResourceParam: "id"}}})
	get("/controllers", list("controllers", "/cluster/sdn/controllers"))
	get("/dns", list("dns", "/cluster/sdn/dns"))
	get("/ipams", list("ipams", "/cluster/sdn/ipams"))
	get("/ipams/{ipam}/status", allocations)
	get("/fabrics", fabrics)
	get("/status", status)
	get("/vnets/{vnet}/firewall/rules", rules)
	k.Path(path+"/zone-options", map[string]api.Route{"GET": {Do: writer(zoneOptions)}})
	k.Path(path+"/zones", map[string]api.Route{
		"GET":  {Do: reader(zones)},
		"POST": {Do: writer(addZone), Audit: row("sdn_zone", "", "zone")},
	})
	k.Path(path+"/zones/{zone}", map[string]api.Route{
		"PUT":    {Do: writer(changeZone), Audit: row("sdn_zone", "zone", "")},
		"DELETE": {Do: writer(deleteZone), Audit: row("sdn_zone", "zone", "")},
	})
	k.Path(path+"/vnets", map[string]api.Route{
		"GET":  {Do: reader(vnets)},
		"POST": {Do: writer(addVNet), Audit: row("sdn_vnet", "", "vnet")},
	})
	k.Path(path+"/vnets/{vnet}", map[string]api.Route{
		"PUT":    {Do: writer(changeVNet), Audit: row("sdn_vnet", "vnet", "")},
		"DELETE": {Do: writer(deleteVNet), Audit: row("sdn_vnet", "vnet", "")},
	})
	k.Path(path+"/vnets/{vnet}/subnets", map[string]api.Route{
		"GET":  {Do: writer(subnets)},
		"POST": {Do: writer(addSubnet), Audit: row("sdn_subnet", "vnet", "")},
	})
	k.Path(path+"/vnets/{vnet}/subnets/{subnet}", map[string]api.Route{
		"PUT":    {Do: writer(changeSubnet), Audit: row("sdn_subnet", "subnet", "")},
		"DELETE": {Do: writer(deleteSubnet), Audit: row("sdn_subnet", "subnet", "")},
	})
}

// request is a call about a cluster whose connection is loaded.
type request struct {
	*api.Call
	conn proxmox.Connection
	id   string
	own  *tenant.Cluster // what a tenant of virtual datacenters may see, else nil
}

func open(c *api.Call, permission string) (*request, error) {
	r := &request{Call: c, id: c.Param("id")}
	if err := c.Can(permission, authz.Connection(r.id)); err != nil {
		return r, err
	}
	var err error
	if r.conn, err = c.PVE(r.id); err != nil {
		return r, err
	}
	infra, err := c.Infra()
	if err != nil {
		return r, err
	}
	if scope, masked := infra.Mask(); masked {
		if r.own = scope.On(r.id); r.own == nil {
			r.own = &tenant.Cluster{}
		}
	}
	return r, nil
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

// reader is for what everyone may see who may see the connection. A tenant of
// virtual datacenters sees its own networks there, and nothing of the cluster.
func reader(do func(*request) error) func(*api.Call) error {
	return func(c *api.Call) error {
		r, err := open(c, "connection.view")
		if err == nil {
			err = do(r)
		}
		if text, ok := words(err); ok {
			return api.Refuse(http.StatusBadGateway, text)
		}
		return err
	}
}

// writer is for the owner of the cluster.
func writer(do func(*request) error) func(*api.Call) error {
	return func(c *api.Call) error {
		r, err := open(c, "connection.manage")
		if err == nil && r.own != nil {
			err = api.Refuse(http.StatusForbidden, "The cluster SDN configuration is managed by the provider")
		}
		if err == nil {
			err = do(r)
		}
		text, ok := words(err)
		if !ok {
			return err
		}
		// Proxmox answers 59x when it cannot reach a node.
		code := http.StatusBadGateway
		var refusal *proxmox.StatusError
		if errors.As(err, &refusal) && refusal.Status == http.StatusNotFound {
			code = http.StatusNotFound
		} else if refusal != nil && refusal.Status >= 400 && refusal.Status < 590 {
			code = http.StatusBadRequest
		}
		return api.Refuse(code, nodes.ErrorText(text))
	}
}

func bad(text string) error { return api.Refuse(http.StatusBadRequest, text) }

// body reads a JSON object.
func (r *request) body() (loose.Object, error) {
	raw, err := io.ReadAll(r.R.Body)
	var o loose.Object
	if err != nil || json.Unmarshal(raw, &o) != nil || o == nil {
		return nil, bad("Expected a JSON object.")
	}
	return o, nil
}

func get[T any](r *request, path string) (T, error) {
	return proxmox.Get[T](r.Context(), r.Proxmox, r.conn, path)
}

func (r *request) send(method, path string, form proxmox.Form) error {
	q := proxmox.Request{Method: method, Path: path}
	if form != nil {
		q.Body = form
	}
	_, err := r.Proxmox.PVE(r.Context(), r.conn, q)
	return err
}

func (r *request) data(status int, v any) error { return r.JSON(status, map[string]any{"data": v}) }

func some[T any](rows []T) []T {
	if rows == nil {
		return []T{}
	}
	return rows
}

func list(name, path string) func(*request) error {
	return func(r *request) error {
		if r.own != nil {
			return r.data(http.StatusOK, Row{name: []any{}})
		}
		rows, err := get[[]any](r, path)
		if err != nil {
			return err
		}
		return r.data(http.StatusOK, Row{name: some(rows)})
	}
}

func allocations(r *request) error {
	name := r.Param("ipam")
	if !ipamID.MatchString(name) {
		return bad("Invalid IPAM name")
	}
	return list("allocations", "/cluster/sdn/ipams/"+proxmox.Escape(name)+"/status")(r)
}

func rules(r *request) error {
	name := r.Param("vnet")
	if r.own != nil && !r.own.VNets.Has(name) {
		return api.Refuse(http.StatusNotFound, "VNet not found")
	}
	if !anyVNet.MatchString(name) {
		return bad("Invalid VNet name")
	}
	rows, err := get[[]any](r, vnetPath(name)+"/firewall/rules")
	if err != nil {
		return err
	}
	return r.data(http.StatusOK, Row{"rules": some(rows)})
}

func fabrics(r *request) error {
	if r.own != nil {
		return r.data(http.StatusOK, Row{"fabrics": []any{}, "nodes": []any{}})
	}
	payload, err := get[any](r, "/cluster/sdn/fabrics")
	var refusal *proxmox.StatusError
	if errors.As(err, &refusal) && refusal.Status == http.StatusNotFound {
		return r.data(http.StatusOK, Row{"unavailable": true, "reason": "pve-version"})
	}
	if err != nil {
		return err
	}
	all, _ := payload.([]any)
	var members any = []any{}
	if o, ok := payload.(Row); ok {
		all, _ = o["fabrics"].([]any)
		if o["nodes"] != nil {
			members = o["nodes"]
		}
	}
	found := []any{}
	for _, f := range all { // without the entries that only describe the path
		if row, ok := f.(Row); ok {
			if _, named := row["fabric"].(string); named {
				found = append(found, row)
			}
		}
	}
	return r.data(http.StatusOK, Row{"fabrics": found, "nodes": members})
}

// apply makes every node use the changes that wait, those of others too.
func apply(c *api.Call) error {
	upid, err := func() (string, error) {
		r, err := open(c, "connection.manage")
		if err != nil {
			return "", err
		}
		if r.own != nil {
			return "", api.Refuse(http.StatusForbidden, "Applying the cluster SDN configuration is reserved to the provider")
		}
		raw, err := c.Proxmox.PVE(c.Context(), r.conn, proxmox.Request{Method: "PUT", Path: "/cluster/sdn"})
		if err != nil || raw == nil {
			return "", err
		}
		var upid string
		return upid, json.Unmarshal(raw, &upid)
	}()
	row := audit.Entry{Action: "sdn.apply", Category: "sdn", ResourceType: "connection", ResourceID: c.Param("id"), Status: audit.Success, Details: map[string]any{"upid": upid}}
	if text, ok := words(err); ok {
		row.Status, row.Details, row.Error = audit.Failure, nil, text
		err = api.Refuse(http.StatusBadGateway, text)
	} else if err != nil {
		return err
	}
	if _, lost := c.Audit.Record(c.Context(), row); lost != nil {
		return lost
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]string{"upid": upid}})
}

// waits reports whether a change to one of the objects is not applied yet.
func waits(rows []Row) bool {
	return slices.ContainsFunc(rows, func(row Row) bool {
		changes, _ := row["pending_changes"].(Row)
		return loose.Truthy(row["pending"]) || len(changes) > 0 || row["state"] == "new" || row["state"] == "changed" || row["state"] == "deleted"
	})
}

// nodeState is the network of one node, with its worst zone as the status.
type nodeState struct {
	Node   string      `json:"node"`
	Status string      `json:"status"`
	Zones  []zoneState `json:"zones"`
}

type zoneState struct {
	Zone   string `json:"zone"`
	Status string `json:"status"`
}

// nodeStates reads the zones from the resources of a cluster. A node that
// missed a change, because it was off, shows up nowhere else. Proxmox VE 9 lists
// zones under "network" and version 8 under "sdn".
func nodeStates(resources []Row, shown func(node, zone string) bool) []nodeState {
	found := map[string]*nodeState{}
	for _, row := range resources {
		node, _ := row["node"].(string)
		var zone string
		if row["type"] == "network" && row["network-type"] == "zone" {
			zone, _ = row["network"].(string)
		} else if row["type"] == "sdn" {
			zone, _ = row["sdn"].(string)
		}
		// localnetwork stands for the plain bridges of the host.
		if node == "" || zone == "" || zone == "localnetwork" || !shown(node, zone) {
			continue
		}
		state, ok := row["status"].(string)
		if !ok {
			state = "unknown"
		}
		n := found[node]
		if n == nil {
			n = &nodeState{Node: node, Status: "ok"}
			found[node] = n
		}
		n.Zones = append(n.Zones, zoneState{zone, state})
		if state == "error" || state == "pending" && n.Status == "ok" {
			n.Status = state
		}
	}
	out := []nodeState{}
	for _, n := range found {
		slices.SortStableFunc(n.Zones, func(a, b zoneState) int { return loose.Compare(a.Zone, b.Zone) })
		out = append(out, *n)
	}
	slices.SortFunc(out, func(a, b nodeState) int { return loose.Compare(a.Node, b.Node) })
	return out
}

func status(r *request) error {
	var (
		version                           Row
		zones, vnets, backends, resources []Row
	)
	read := func(path string, into any) func() {
		return func() {
			raw, err := r.Proxmox.PVE(r.Context(), r.conn, proxmox.Request{Path: path})
			if err == nil && raw != nil {
				err = json.Unmarshal(raw, into)
			}
			if err != nil {
				r.Log.Warn("cannot read a part of the network of a cluster", "connection", r.id, "path", path, "error", err)
			}
		}
	}
	atOnce(read("/version", &version), read("/cluster/sdn/zones?pending=1", &zones), read("/cluster/sdn/vnets?pending=1", &vnets), read("/cluster/sdn/ipams", &backends), read("/cluster/resources", &resources))

	shown := func(string, string) bool { return true }
	names := []string{}
	if r.own != nil {
		vnets = r.ownVNets(vnets)
		zones = zonesOf(zones, vnets)
		mine := map[string]bool{}
		for _, z := range zones {
			mine[loose.Text(z["zone"])] = true
		}
		shown = func(node, zone string) bool { return mine[zone] && r.own.Nodes.Has(node) }
	} else {
		for _, b := range backends {
			if loose.Truthy(b["ipam"]) {
				names = append(names, loose.Text(b["ipam"]))
			}
		}
	}
	states := nodeStates(resources, shown)
	staged := waits(zones) || waits(vnets)

	release := "0.0.0"
	for _, key := range []string{"release", "version"} {
		if loose.Truthy(version[key]) {
			release = loose.Text(version[key])
		}
	}
	major, _, _ := strings.Cut(release, ".")
	number, _ := strconv.Atoi(major)
	about := Row{"release": release}
	if id, ok := version["repoid"]; ok {
		about["repoid"] = id
	}
	return r.data(http.StatusOK, Row{
		"version": about, "pveMajor": number, "configPending": staged, "nodes": states, "ipamBackends": names,
		"pending": staged || slices.ContainsFunc(states, func(n nodeState) bool { return n.Status != "ok" }),
	})
}

// ownVNets keeps the networks of the tenant.
func (r *request) ownVNets(vnets []Row) []Row {
	out := []Row{}
	for _, v := range vnets {
		if name, ok := v["vnet"].(string); ok && r.own.VNets.Has(name) {
			out = append(out, v)
		}
	}
	return out
}

// zonesOf keeps the zones that hold one of the networks.
func zonesOf(zones, vnets []Row) []Row {
	used := map[string]bool{}
	for _, v := range vnets {
		if name, ok := v["zone"].(string); ok {
			used[name] = true
		}
	}
	out := []Row{}
	for _, z := range zones {
		if name, ok := z["zone"].(string); ok && used[name] {
			out = append(out, z)
		}
	}
	return out
}
