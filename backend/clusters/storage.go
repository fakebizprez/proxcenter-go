package clusters

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// ownStorages lets in those who manage a connection for its owner. A tenant with
// a virtual datacenter on a cluster never changes its storages.
func ownStorages(c *api.Call, verb string) error {
	if err := c.Can(manage, authz.Connection(c.Param("id"))); err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	if _, masked := infra.Mask(); masked {
		return api.Refuse(http.StatusForbidden, verb+" a storage is reserved to the owner of the cluster")
	}
	return nil
}

// toChange is load for a change, which goes on when the caller leaves: a half
// done one would be worse.
func toChange(c *api.Call) (cluster, error) {
	c.R = c.R.WithContext(context.WithoutCancel(c.R.Context()))
	return load(c)
}

// record writes an audit row about a storage. A failure of its own must not
// hide what Proxmox did.
func (k cluster) record(action, storage, status, problem string, details row) {
	details["connectionId"] = k.id
	entry := audit.Entry{Action: action, Category: "storage", ResourceType: "storage", ResourceID: storage, ResourceName: storage, Status: status, Error: problem, Details: details}
	if _, err := k.Audit.Record(k.ctx, entry); err != nil {
		k.Log.Error("a change of a storage has no audit row", "connection", k.id, "storage", storage, "action", action, "error", err)
	}
}

// ours reports whether an error comes from ProxCenter itself, such as from its
// database, and not from Proxmox. Its text is only for the log.
func ours(err error) bool {
	var (
		status  *proxmox.StatusError
		connect *proxmox.ConnError
	)
	return !isRefusal(err) && !errors.As(err, &status) && !errors.As(err, &connect) && !errors.Is(err, proxmox.ErrNotFound)
}

func problem(err error) string {
	if ours(err) {
		return "Server error"
	}
	if r := (*api.Refusal)(nil); errors.As(err, &r) {
		switch body := r.Body.(type) {
		case row:
			return text(body["error"])
		case web.Error:
			return body.Error
		}
	}
	return reasonByField(err)
}

// failed is the function failed, with the errors of ProxCenter itself in the log.
func (k cluster) failed(err error, body loose.Object) (status int, message string) {
	if ours(err) {
		k.Log.Error("cannot work on a storage", "connection", k.id, "error", err)
	}
	return failed(err, body)
}

// failed words what went wrong, without the secrets of the request.
func failed(err error, body loose.Object) (status int, message string) {
	message = problem(err)
	fields, _ := body["fields"].(row)
	for _, key := range []string{"password", "keyring"} {
		if secret := text(fields[key]); len(secret) >= 3 {
			message = strings.ReplaceAll(message, secret, "***")
		}
	}
	return refusalStatus(err), message
}

// unknownNodes refuses nodes the cluster does not have. Proxmox would take them
// and no node could use the storage.
func (k cluster) unknownNodes(nodes []string) error {
	if len(nodes) == 0 {
		return nil
	}
	rows, _, err := k.rows("/nodes")
	if err != nil {
		return err
	}
	var unknown []string
	for _, n := range nodes {
		if !slices.ContainsFunc(rows, func(r row) bool { return r["node"] == n }) {
			unknown = append(unknown, n)
		}
	}
	if len(unknown) > 0 {
		return api.Refuse(http.StatusBadRequest, "Unknown node(s) on this cluster: "+strings.Join(unknown, ", "))
	}
	return nil
}

func isRefusal(err error) bool {
	var r *api.Refusal
	return errors.As(err, &r)
}

func addStorage(c *api.Call) error {
	if err := ownStorages(c, "Attaching"); err != nil {
		return err
	}
	body, err := loose.Read(c.R.Body)
	if err != nil && !errors.Is(err, loose.ErrNull) {
		return api.Refuse(http.StatusBadRequest, "Invalid JSON body")
	}
	kind := loose.Text(body["type"])
	if body["type"] == nil || kind == "pbs" {
		return attachBackups(c, body)
	}
	if _, ok := storageTypes[kind]; !ok {
		return api.Refuse(http.StatusBadRequest, "Unsupported storage type")
	}
	set, err := readSettings(kind, body, false)
	if err != nil {
		return err
	}
	name, details := set.get("storage"), set.shown()
	k, err := toChange(c)
	k.id = c.Param("id")
	if err == nil {
		err = k.unknownNodes(splitNames(set.get("nodes")))
		if isRefusal(err) {
			return err
		}
	}
	if err == nil {
		_, err = k.Proxmox.PVE(k.ctx, k.conn, proxmox.Request{Method: http.MethodPost, Path: "/storage", Body: set.form})
	}
	if err != nil {
		status, message := k.failed(err, body)
		k.record("create", name, audit.Failure, message, details)
		return api.Refuse(status, message)
	}
	inactive, unverified := []string{}, []string{}
	if set.get("disable") != "1" {
		inactive, unverified = k.activation(name, splitNames(set.get("nodes")))
	}
	details["connectionName"] = k.conn.Name
	if len(inactive) > 0 {
		details["inactiveOn"] = inactive
	}
	k.record("create", name, audit.Success, "", details)
	return c.JSON(http.StatusCreated, data{row{"storage": name, "type": kind, "inactive": inactive, "unverified": unverified}})
}

// splitNames reads a list as Proxmox writes it.
func splitNames(s string) (out []string) {
	for _, name := range strings.Split(s, ",") {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// inPairs runs f for each name, two at a time, so that a slow storage does not
// take all the workers of a node.
func inPairs(names []string, f func(string)) {
	for pair := range slices.Chunk(names, 2) {
		each(len(pair), func(i int) { f(pair[i]) })
	}
}

func (k cluster) within(limit time.Duration, path string) (v any, err error) {
	raw, err := k.Proxmox.PVE(k.ctx, k.conn, proxmox.Request{Path: path, Timeout: limit})
	if err == nil && raw != nil {
		err = json.Unmarshal(raw, &v)
	}
	return v, err
}

// activation tells where a new storage is not active, and where that cannot be
// read. Proxmox also takes a storage no node can use. The first login to an
// iSCSI target takes seconds, so a node gets three looks.
func (k cluster) activation(storage string, nodes []string) (inactive, unverified []string) {
	inactive, unverified = []string{}, []string{}
	if len(nodes) == 0 {
		rows, _, err := k.rows("/nodes")
		if err != nil {
			return inactive, unverified
		}
		for _, r := range rows {
			if node := text(r["node"]); node != "" && r["status"] == "online" {
				nodes = append(nodes, node)
			} else if node != "" {
				unverified = append(unverified, node)
			}
		}
	}
	for look := range 3 {
		if look > 0 {
			time.Sleep(5 * time.Second)
		}
		active, unread := make([]bool, len(nodes)), make([]bool, len(nodes))
		inPairs(nodes, func(node string) {
			v, err := k.within(10*time.Second, "/nodes/"+proxmox.Escape(node)+"/storage/"+proxmox.Escape(storage)+"/status")
			status, _ := v.(row)
			n, _ := loose.Numeric(status["active"])
			at := slices.Index(nodes, node)
			active[at], unread[at] = n == 1, err != nil
		})
		var again []string
		for i, node := range nodes {
			if unread[i] {
				unverified = append(unverified, node)
			} else if !active[i] {
				again = append(again, node)
			}
		}
		if nodes = again; len(nodes) == 0 {
			break
		}
	}
	inactive = append(inactive, nodes...)
	slices.SortFunc(inactive, loose.Compare)
	slices.SortFunc(unverified, loose.Compare)
	return inactive, unverified
}

// config reads the settings of a storage.
func (k cluster) config(storage string) (row, error) {
	v, err := k.get("/storage/" + proxmox.Escape(storage))
	config, _ := v.(row)
	return config, err
}

func readStorage(c *api.Call) error {
	if err := ownStorages(c, "Editing"); err != nil {
		return err
	}
	name := c.Param("storage")
	if !storageName.MatchString(name) {
		return api.Refuse(http.StatusBadRequest, "Invalid storage id")
	}
	k, err := load(c)
	if err != nil {
		return err
	}
	config, err := k.config(name)
	if err != nil {
		return api.Refuse(k.failed(err, nil))
	}
	return c.JSON(http.StatusOK, data{withoutSecrets(config)})
}

func changeStorage(c *api.Call) error {
	if err := ownStorages(c, "Editing"); err != nil {
		return err
	}
	name := c.Param("storage")
	if !storageName.MatchString(name) {
		return api.Refuse(http.StatusBadRequest, "Invalid storage id")
	}
	raw, err := io.ReadAll(c.R.Body)
	if err != nil {
		return err
	}
	var sent any
	if json.Unmarshal(raw, &sent) != nil {
		sent = nil
	}
	body, ok := sent.(row)
	if _, isList := sent.(list); !ok && !isList {
		return api.Refuse(http.StatusBadRequest, "Invalid JSON body")
	}
	k, err := toChange(c)
	k.id = c.Param("id")
	var (
		kind    string
		set     settings
		cleared = []string{}
	)
	if err == nil {
		var config row
		if config, err = k.config(name); err == nil {
			kind = text(config["type"])
			if _, ok := storageTypes[kind]; !ok {
				return api.Refuse(http.StatusBadRequest, "This storage type is not edited from here")
			}
			if set, err = readSettings(kind, body, true); err != nil {
				return err
			}
			for _, key := range set.clears {
				if _, there := config[key]; there {
					cleared = append(cleared, key)
				}
			}
			form := slices.Clone(set.form)
			if len(cleared) > 0 {
				form.Add("delete", strings.Join(cleared, ","))
			}
			// Proxmox refuses the change when someone else made one meanwhile.
			if digest := loose.Text(config["digest"]); digest != "" {
				form.Add("digest", digest)
			}
			_, err = k.Proxmox.PVE(k.ctx, k.conn, proxmox.Request{Method: http.MethodPut, Path: "/storage/" + proxmox.Escape(name), Body: form})
		}
	}
	if err != nil {
		status, message := k.failed(err, body)
		k.record("update", name, audit.Failure, message, row{})
		return api.Refuse(status, message)
	}
	details := set.shown()
	details["connectionName"], details["type"], details["cleared"] = k.conn.Name, kind, cleared
	k.record("update", name, audit.Success, "", details)
	return c.JSON(http.StatusOK, data{row{"storage": name, "type": kind}})
}

func removeStorage(c *api.Call) error {
	if err := ownStorages(c, "Detaching"); err != nil {
		return err
	}
	name := c.Param("storage")
	k, err := toChange(c)
	k.id = c.Param("id")
	var answer row
	if err == nil {
		config, unread := k.config(name)
		if kind := loose.Text(config["type"]); unread == nil && kind != "" && kind != "pbs" {
			if !storageName.MatchString(name) {
				return api.Refuse(http.StatusBadRequest, "Invalid storage id")
			}
			answer, err = k.dropStorage(name, config)
			if isRefusal(err) {
				return err
			}
		} else {
			answer, err = k.detachBackups(name)
		}
	}
	if err == nil {
		return c.JSON(http.StatusOK, data{answer})
	}
	if s := (*proxmox.StatusError)(nil); errors.As(err, &s) {
		return api.Refuse(k.failed(err, nil))
	}
	k.record("delete", name, audit.Failure, problem(err), row{"type": "pbs"})
	return err
}

// dropStorage takes a storage out of the configuration unless something still
// uses it. The data on it stays.
func (k cluster) dropStorage(name string, config row) (row, error) {
	force := k.R.URL.Query().Get("force") == "1"
	use := k.usage(name, config)
	if len(use.guests) > 0 || len(use.jobs) > 0 || len(use.storages) > 0 {
		ids := []int{}
		for _, vmid := range use.guests {
			ids = append(ids, vmid)
		}
		slices.Sort(ids)
		return nil, &api.Refusal{Status: http.StatusConflict, Body: row{
			"error": "This storage is still in use", "code": "STORAGE_IN_USE",
			"vmids": slices.Compact(ids), "volumes": len(use.guests), "backupJobs": use.jobs, "storages": use.storages,
		}}
	}
	if len(use.unread) > 0 && !force {
		return nil, &api.Refusal{Status: http.StatusConflict, Body: row{
			"error": "The usage of this storage could not be read everywhere", "code": "STORAGE_USAGE_UNVERIFIED", "unverified": use.unread,
		}}
	}
	if err := k.deleteStorage(name); err != nil {
		return nil, err
	}
	k.record("delete", name, audit.Success, "", row{"connectionName": k.conn.Name, "type": config["type"], "forced": force && len(use.unread) > 0, "unverified": use.unread})
	return row{"storage": name, "removed": true}, nil
}

func (k cluster) deleteStorage(name string) error {
	_, err := k.Proxmox.PVE(k.ctx, k.conn, proxmox.Request{Method: http.MethodDelete, Path: "/storage/" + proxmox.Escape(name)})
	return err
}

// use is what still needs a storage.
type use struct {
	guests   map[string]int // the guest of each volume
	jobs     []string       // backup jobs
	storages []string       // storages built on it
	unread   []string       // what could not be read
}

func (k cluster) usage(name string, config row) use {
	u := use{guests: map[string]int{}, jobs: []string{}, storages: []string{}, unread: []string{}}
	all, _, err := k.rows("/nodes")
	if err != nil {
		k.Log.Warn("cannot list the nodes that have a storage", "connection", k.id, "storage", name, "error", err)
	}
	nodes := splitNames(loose.Text(config["nodes"]))
	if len(nodes) == 0 {
		for _, r := range all {
			if node := loose.Text(r["node"]); node != "" {
				nodes = append(nodes, node)
			}
		}
		if len(nodes) == 0 {
			u.unread = append(u.unread, "nodes")
		}
	}
	volumes := func(node string) (rows []row, err error) {
		v, err := k.within(20*time.Second, "/nodes/"+proxmox.Escape(node)+"/storage/"+proxmox.Escape(name)+"/content")
		rows, _ = objects(v)
		return rows, err
	}
	count := func(rows []row) {
		for _, r := range rows {
			if vmid, _ := loose.Whole(r["vmid"]); vmid > 0 && (r["content"] == "images" || r["content"] == "rootdir") {
				u.guests[loose.Text(r["volid"])] = vmid
			}
		}
	}
	if isShared(config) {
		// The first node that answers speaks for all of them.
		for _, node := range nodes {
			rows, err := volumes(node)
			if err == nil {
				count(rows)
				u.unread = []string{}
				break
			}
			u.unread = append(u.unread, node)
		}
	} else {
		found, failures := make([][]row, len(nodes)), make([]error, len(nodes))
		inPairs(nodes, func(node string) {
			at := slices.Index(nodes, node)
			found[at], failures[at] = volumes(node)
		})
		for i, node := range nodes {
			count(found[i])
			if failures[i] != nil {
				u.unread = append(u.unread, node)
			}
		}
	}

	jobs, _, err := k.rows("/cluster/backup")
	if err != nil {
		u.unread = append(u.unread, "backup jobs")
	}
	for _, j := range jobs {
		if j["storage"] == name {
			u.jobs = append(u.jobs, loose.Text(j["id"]))
		}
	}
	storages, _, err := k.rows("/storage")
	if err != nil {
		u.unread = append(u.unread, "storage.cfg")
	}
	for _, s := range storages {
		if s["storage"] != name && strings.HasPrefix(loose.Text(s["base"]), name+":") {
			u.storages = append(u.storages, cmp.Or(loose.Text(s["storage"]), "?"))
		}
	}
	return u
}
