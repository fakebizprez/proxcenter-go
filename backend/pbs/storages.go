package pbs

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// identity is how a Backup Server is recognized in the settings of a cluster:
// by its address as it is written, or by its certificate.
type identity struct{ host, certificate string }

func identityOf(address, fingerprint string) identity {
	host := strings.ToLower(address)
	if u, err := url.Parse(address); err == nil && u.Hostname() != "" {
		host = strings.ToLower(u.Hostname())
	}
	return identity{host, certificate(fingerprint)}
}

// certificate returns the 64 digits of a fingerprint, or "" when it is not one.
func certificate(text string) string {
	digits := strings.Map(func(r rune) rune {
		if strings.ContainsRune("0123456789ABCDEF", r) {
			return r
		}
		return -1
	}, strings.ToUpper(text))
	if len(digits) != 64 {
		return ""
	}
	return digits
}

// reachedBy reports whether a storage of a cluster leads to this server.
func (i identity) reachedBy(storage row) bool {
	name, named := storage["server"].(string)
	name = strings.TrimSpace(name)
	if named && strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(name, "["), "]")) == i.host {
		return true
	}
	print, _ := storage["fingerprint"].(string)
	return i.certificate != "" && certificate(print) == i.certificate
}

// pve reads a list from a cluster.
func pve(c *api.Call, conn proxmox.Connection, path string, wait time.Duration) ([]row, error) {
	raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Path: path, Timeout: wait})
	if err != nil || raw == nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return objects(v), nil
}

type connection struct{ ID, Name, Type, BaseURL, Fingerprint string }

// storages answers GET pbs-storages: the storages of the clusters that lead to
// a Backup Server, and which server that is.
func storages(c *api.Call) error {
	scope, err := c.Scope("backup.view")
	if err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT id, name, type, "baseUrl", coalesce(fingerprint, '') FROM "Connection" WHERE tenant_id = $1 AND type IN ('pve', 'pbs') ORDER BY "createdAt", id`, c.Caller.Tenant)
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[connection])
	if err != nil {
		return err
	}
	var clusters, servers []connection
	for _, conn := range all {
		switch {
		case !scope.ShowsConnection(conn.ID):
		case conn.Type == "pve":
			clusters = append(clusters, conn)
		case conn.BaseURL != "":
			servers = append(servers, conn)
		}
	}
	found := each(clusters, func(cluster connection) []row {
		out, err := storagesIn(c, cluster, servers)
		if err != nil {
			c.Log.Warn("cannot read the storages of a cluster", "connection", cluster.ID, "error", err)
		}
		return out
	})
	return c.JSON(http.StatusOK, data{append([]row{}, slices.Concat(found...)...)})
}

func storagesIn(c *api.Call, cluster connection, servers []connection) ([]row, error) {
	conn, err := c.PVE(cluster.ID)
	if err != nil {
		return nil, err
	}
	all, err := pve(c, conn, "/storage", 0)
	if err != nil {
		return nil, err
	}
	all = slices.DeleteFunc(all, func(st row) bool { return st["type"] != "pbs" })
	if len(all) == 0 {
		return nil, nil
	}
	resources, _ := pve(c, conn, "/cluster/resources", 0) // only tells where the storages are
	var out []row
	for _, st := range all {
		var nodes any
		var on []any
		for _, r := range resources {
			if r["type"] == "storage" && r["storage"] == st["storage"] && loose.Truthy(r["node"]) {
				on = append(on, r["node"])
			}
		}
		if len(on) > 0 {
			nodes = on
		}
		content := []string{}
		if loose.Truthy(st["content"]) {
			content = strings.Split(loose.Text(st["content"]), ",")
		}
		shown := row{
			"pveId": cluster.ID, "pveName": cluster.Name, "pbsServer": or(st["server"], nil), "pbsDatastore": or(st["datastore"], nil), "pbsFingerprint": or(st["fingerprint"], nil), "pbsUsername": or(st["username"], nil),
			"pbsId": nil, "pbsName": nil, "nodes": nodes, "content": content, "enabled": st["disable"] != 1.0,
		}
		copyFields(shown, st, "storageName", "storage")
		for _, s := range servers {
			if identityOf(s.BaseURL, s.Fingerprint).reachedBy(st) {
				shown["pbsId"], shown["pbsName"] = s.ID, s.Name
				break
			}
		}
		out = append(out, shown)
	}
	return out, nil
}

// waitStorages is how long a cluster has to list its storages.
const waitStorages = 10 * time.Second

// storagesOf answers GET pve-storages: the storages of the clusters that lead
// to one namespace of the server.
func storagesOf(c *api.Call) error {
	s, err := openPart(c, "backup.view")
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	at := tenant.Namespace{Datastore: strings.TrimSpace(q.Get("datastore")), Namespace: strings.TrimSpace(q.Get("ns"))}
	if at.Datastore == "" {
		return api.Refuse(http.StatusBadRequest, "Missing required parameter: datastore")
	}
	if s.allowed != nil && !slices.Contains(s.allowed, at) {
		return api.Refuse(http.StatusForbidden, "Backup not accessible for this tenant")
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	var fingerprint string
	if err := c.DB.QueryRow(c.Context(), `SELECT coalesce(fingerprint, '') FROM "Connection" WHERE id = $1`, s.conn.ID).Scan(&fingerprint); err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT id, name FROM "Connection" WHERE type = 'pve' ORDER BY name, id`)
	if err != nil {
		return err
	}
	type cluster struct{ ID, Name string }
	clusters, err := pgx.CollectRows(rows, pgx.RowToStructByPos[cluster])
	if err != nil {
		return err
	}
	ids, every := infra.Connections()
	scope, masked := infra.Mask()
	server := identityOf(s.conn.BaseURL, fingerprint)
	found := each(clusters, func(cl cluster) []row {
		if !every && !ids.Has(cl.ID) || c.Can("backup.view", authz.Connection(cl.ID)) != nil {
			return nil
		}
		conn, err := c.PVE(cl.ID)
		var all []row
		if err == nil {
			all, err = pve(c, conn, "/storage", waitStorages)
		}
		if err != nil {
			c.Log.Warn("cannot read the storages of a cluster", "connection", cl.ID, "error", err)
			return nil
		}
		var out []row
		for _, st := range all {
			name := loose.Text(st["storage"])
			if st["type"] != "pbs" || !server.reachedBy(st) || st["datastore"] != at.Datastore || loose.Text(st["namespace"]) != at.Namespace || masked && !scope.On(cl.ID).Storages.Has(name) {
				continue
			}
			nodes := []string{} // none means all of them
			text, _ := st["nodes"].(string)
			for _, n := range strings.Split(text, ",") {
				if n = strings.TrimSpace(n); n != "" {
					nodes = append(nodes, n)
				}
			}
			out = append(out, row{"connId": cl.ID, "connName": cl.Name, "storage": name, "nodes": nodes})
		}
		return out
	})
	return c.JSON(http.StatusOK, data{append([]row{}, slices.Concat(found...)...)})
}
