// Package ceph has the routes about Ceph: its state, pools, OSDs, flags and
// services, and its installation on a cluster.
//
// Most of it goes through Proxmox. Proxmox lets only root create and destroy an
// OSD and has no API to install the packages, so those run pveceph over SSH.
package ceph

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Row is a JSON object.
type Row = tenant.Row

// Register adds the routes.
func Register(k *api.Kit) {
	const (
		cluster = "/api/v1/connections/{id}/ceph"
		node    = "/api/v1/connections/{id}/nodes/{node}/ceph"
	)
	storage := func(kind, param, field, action string) *audit.Route {
		return &audit.Route{Category: "storage", Action: action, ResourceType: kind, ResourceParam: param, ResourceBodyField: field}
	}
	onNode := func(action string) *audit.Route {
		return &audit.Route{Category: "nodes", Action: action, ResourceType: "node", ResourceParam: "node"}
	}
	flag := &audit.Route{Category: "cluster", ResourceType: "ceph_flag", ResourceParam: "id"}
	scrapes := newExporters()

	k.Path(cluster, map[string]api.Route{"GET": {Do: onCluster("connection.view", overview, overviewError)}})
	k.Path(cluster+"/status", map[string]api.Route{"GET": {Do: onCluster("connection.view", status, nil)}})
	k.Path(cluster+"/live", map[string]api.Route{"GET": {Do: onCluster("connection.view", live, hidden("Failed to read the Ceph status"))}})
	k.Path(cluster+"/crush", map[string]api.Route{"GET": {Do: onCluster("connection.view", crush, hidden("Failed to read the CRUSH map"))}})
	k.Path(cluster+"/log", map[string]api.Route{"GET": {Do: onCluster("connection.view", clusterLog, nil)}})
	k.Path(cluster+"/exporter", map[string]api.Route{"GET": {Do: onCluster("connection.view", scrapes.cluster, private("Failed to read the Ceph exporter"))}})
	k.Path(cluster+"/preflight", map[string]api.Route{"GET": {Do: onCluster("storage.admin", preflight, found)}})
	k.Path(cluster+"/init", map[string]api.Route{"POST": {Do: onCluster("storage.admin", start, found), Audit: storage("connection", "id", "", "ceph_init")}})
	k.Path(cluster+"/pools", map[string]api.Route{"POST": {Do: onCluster("storage.admin", addPool, found), Audit: storage("ceph_pool", "", "name", "ceph_pool_create")}})
	k.Path(cluster+"/pools/{pool}", map[string]api.Route{
		"PUT":    {Do: onCluster("storage.admin", changePool, found), Audit: storage("ceph_pool", "pool", "", "ceph_pool_update")},
		"DELETE": {Do: onCluster("storage.admin", deletePool, found), Audit: storage("ceph_pool", "pool", "", "ceph_pool_delete")},
	})
	k.Path(cluster+"/filesystems", map[string]api.Route{
		"GET":  {Do: onCluster("storage.admin", fileSystems, found)},
		"POST": {Do: onCluster("storage.admin", addFileSystem, found), Audit: storage("ceph_filesystem", "", "name", "ceph_filesystem_create")},
	})
	k.Path(cluster+"/filesystems/{fs}", map[string]api.Route{
		"DELETE": {Do: onCluster("storage.admin", deleteFileSystem, found), Audit: storage("ceph_filesystem", "fs", "", "ceph_filesystem_delete")},
	})
	k.Path(cluster+"/flags", map[string]api.Route{
		"GET":    {Do: onCluster("node.view", flags, nil)},
		"PUT":    {Do: onCluster("storage.admin", setFlag(true), nil), Audit: flag},
		"DELETE": {Do: onCluster("storage.admin", setFlag(false), nil), Audit: flag},
	})

	k.Path(node, map[string]api.Route{"GET": {Do: ofNode("node.view", nodeState, nil)}})
	k.Path(node+"/exporter", map[string]api.Route{"GET": {Do: ofNode("connection.view", scrapes.osd, private("Failed to read the Ceph exporter"))}})
	k.Path(node+"/create", map[string]api.Route{"POST": {Do: ofNode("storage.admin", addDaemon, found), Audit: onNode("ceph_create")}})
	k.Path(node+"/service", map[string]api.Route{"POST": {Do: ofNode("storage.admin", service, found), Audit: onNode("ceph_service")}})
	k.Path(node+"/service/{service}", map[string]api.Route{"DELETE": {Do: ofNode("storage.admin", removeService, found), Audit: &audit.Route{Category: "nodes", Action: "ceph_destroy", ResourceType: "ceph_service", ResourceParam: "service"}}})
	k.Path(node+"/mds", map[string]api.Route{"POST": {Do: ofNode("storage.admin", addFileServer, found), Audit: onNode("ceph_mds_create")}})
	k.Path(node+"/safety", map[string]api.Route{"GET": {Do: ofNode("storage.admin", safety, found)}})
	k.Path(node+"/disks", map[string]api.Route{"GET": {Do: ofNode("storage.admin", disks, found)}})
	k.Path(node+"/install", map[string]api.Route{
		"GET":  {Do: ofNode("storage.admin", installation, found)},
		"POST": {Do: ofNode("storage.admin", install, found), Audit: onNode("ceph_install")},
	})
	k.Path(node+"/noout", map[string]api.Route{
		"GET":    {Do: ofNode("node.view", noout, found)},
		"POST":   {Do: ofNode("node.manage", setNoout, found), Audit: onNode("ceph_noout")},
		"DELETE": {Do: ofNode("node.manage", clearNoout, found), Audit: onNode("ceph_noout")},
	})
	k.Path(node+"/osd", map[string]api.Route{"POST": {Do: ofNode("storage.admin", createOSD, found), Audit: onNode("ceph_osd_create")}})
	k.Path(node+"/osd/{osdid}", map[string]api.Route{
		"POST":   {Do: ofOSD(actOnOSD, private("Failed to act on the OSD")), Audit: onNode("ceph_osd")},
		"DELETE": {Do: ofOSD(destroyOSD, found), Audit: onNode("ceph_osd_destroy")},
	})
	k.Path(node+"/osd/{osdid}/ok-to-stop", map[string]api.Route{
		"POST": {Do: ofOSD(okToStop, private("Failed to check the OSD")), NoAudit: "Read-only precheck (ceph osd ok-to-stop), changes nothing"},
	})
}

// request is a call the caller may make.
type request struct {
	*api.Call
	id, node string
	conn     proxmox.Connection // after load
}

// wording turns an error into the answer of a route. It gets no refusal.
type wording func(*request, error) error

func onCluster(permission string, do func(*request) error, words wording) func(*api.Call) error {
	return func(c *api.Call) error {
		return permitted(&request{Call: c, id: c.Param("id")}, permission, authz.Connection(c.Param("id")), do, words)
	}
}

// ofNode is for a route about one node, and checks the permission on it.
func ofNode(permission string, do func(*request) error, words wording) func(*api.Call) error {
	return func(c *api.Call) error {
		node, err := nodessh.NodeName(c.Param("node"))
		if err != nil {
			return bad("Invalid node name")
		}
		return permitted(&request{Call: c, id: c.Param("id"), node: node}, permission, authz.Node(c.Param("id"), node), do, words)
	}
}

func permitted(r *request, permission string, on authz.Resource, do func(*request) error, words wording) error {
	err := r.Can(permission, on)
	if err == nil {
		err = r.NotIaaS()
	}
	if err != nil {
		return err
	}
	err = do(r)
	var refusal *api.Refusal
	if err == nil || words == nil || errors.As(err, &refusal) {
		return err
	}
	return words(r, err)
}

// found tells an unknown connection from other errors.
func found(_ *request, err error) error {
	if errors.Is(err, proxmox.ErrNotFound) {
		return api.Refuse(http.StatusNotFound, "Connection not found")
	}
	return err
}

// private is found, and keeps the text of any other error in the log.
func private(text string) wording {
	return func(r *request, err error) error {
		if errors.Is(err, proxmox.ErrNotFound) {
			return found(r, err)
		}
		r.Log.Error("ceph: "+text, "connection", r.id, "node", r.node, "error", err)
		return api.Refuse(http.StatusInternalServerError, text)
	}
}

// hidden is private, and says when the cluster has no Ceph.
func hidden(text string) wording {
	return func(r *request, err error) error {
		if absent(err) {
			return noCeph("Ceph not available on this cluster")
		}
		return private(text)(r, err)
	}
}

func noCeph(text string) error {
	return &api.Refusal{Status: http.StatusNotFound, Body: Row{"error": text, "hasCeph": false}}
}

func bad(text string) error { return api.Refuse(http.StatusBadRequest, text) }

// coded is a refusal with a code the interface knows.
func coded(status int, code, text string, more Row) error {
	body := Row{"error": text, "code": code}
	for k, v := range more {
		body[k] = v
	}
	return &api.Refusal{Status: status, Body: body}
}

// load reads the connection. It comes after the checks of what was sent.
func (r *request) load() (err error) {
	r.conn, err = r.PVE(r.id)
	return err
}

// lasting is a context for what must not stop halfway when the caller leaves.
func (r *request) lasting() context.Context { return context.WithoutCancel(r.Context()) }

func (r *request) get(path string) (any, error) {
	return proxmox.Get[any](r.Context(), r.Proxmox, r.conn, path)
}

// try reads a path that may fail, which gives nil.
func (r *request) try(path string) any {
	v, err := r.get(path)
	if err != nil {
		return nil
	}
	return v
}

// send makes one change and returns what Proxmox answers, often a task.
func (r *request) send(method, path string, form proxmox.Form) (any, error) {
	q := proxmox.Request{Method: method, Path: path}
	if form != nil {
		q.Body = form
	}
	raw, err := r.Proxmox.PVE(r.lasting(), r.conn, q)
	if err != nil || raw == nil {
		return nil, err
	}
	var v any
	err = json.Unmarshal(raw, &v)
	return v, err
}

func (r *request) data(v any) error { return r.JSON(http.StatusOK, Row{"data": v}) }

func (r *request) query(name string) string { return r.R.URL.Query().Get(name) }

// body reads what was sent. Anything but a JSON object has no fields.
func (r *request) body() (loose.Object, error) {
	o, err := loose.ReadOr(r.R.Body)
	if errors.Is(err, loose.ErrNull) {
		return loose.Object{}, nil
	}
	return o, err
}

func at(node, path string) string { return "/nodes/" + proxmox.Escape(node) + path }

// together runs functions at the same time.
func together(all ...func()) {
	var wg sync.WaitGroup
	for _, f := range all {
		wg.Go(f)
	}
	wg.Wait()
}

// Reading JSON the way the pages expect it.

func rec(v any) Row    { o, _ := v.(Row); return o }
func list(v any) []any { l, _ := v.([]any); return l }
func text(v any) string {
	s, _ := v.(string)
	return s
}

// number returns a number, and 0 for anything else.
func number(v any) float64 { n, _ := v.(float64); return n }

// or returns the first value JavaScript takes for true, or else the last one.
func or(values ...any) any {
	for _, v := range values {
		if loose.Truthy(v) {
			return v
		}
	}
	return values[len(values)-1]
}

// given returns the first value that is not null.
func given(values ...any) any {
	for _, v := range values {
		if v != nil {
			return v
		}
	}
	return nil
}

// pick copies the first of some fields that JavaScript takes for true. When
// there is none the last one counts, and is left out when it is not there.
func pick(to Row, key string, from Row, keys ...string) {
	for _, k := range keys {
		if loose.Truthy(from[k]) {
			to[key] = from[k]
			return
		}
	}
	if v, ok := from[keys[len(keys)-1]]; ok {
		to[key] = v
	}
}

// copyTo copies the fields that are there.
func copyTo(to Row, from Row, keys ...string) {
	for _, k := range keys {
		if v, ok := from[k]; ok {
			to[k] = v
		}
	}
}

// some gives an empty list for none.
func some[T any](l []T) []T {
	if l == nil {
		return []T{}
	}
	return l
}

func before(s, sep string) string { s, _, _ = strings.Cut(s, sep); return s }
