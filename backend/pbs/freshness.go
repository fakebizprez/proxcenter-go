package pbs

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// machineRow is a guest and its newest backup. Without a backup the rest is null,
// so that the answer also tells which guests have none.
type machineRow struct {
	Conn       string   `json:"connId"`
	ConnName   string   `json:"connectionName"`
	VMID       string   `json:"vmid"`
	Kind       string   `json:"backupType"`
	Time       *float64 `json:"latestBackupTime"`
	ISO        *string  `json:"latestBackupIso"`
	Age        *int64   `json:"ageSeconds"`
	Datastore  *string  `json:"datastore"`
	Namespace  *string  `json:"namespace"`
	Server     *string  `json:"pbsConnectionId"`
	ServerName *string  `json:"pbsConnectionName"`
	Size       *float64 `json:"sizeBytes"`
	Verified   *bool    `json:"verified"`
	Warnings   []string `json:"warnings"`
}

// place is a namespace of a server.
type place struct{ server, store, namespace string }

// candidate is the newest backup of a machine from the same clusters.
type candidate struct {
	backup
	server, serverName string
	from               tenant.Set // the clusters that write there, nil when unknown
}

func (c candidate) place() string { return c.server + "/" + c.store + "/" + c.ns }

// pick returns the newest backup that is certainly of a guest in this cluster.
// Where it is unknown who wrote a backup, it counts unless a guest of another
// cluster has the same id. doubt reports that this was the reason to find none.
func pick(from map[string]candidate, cluster string, shared bool) (hit *candidate, doubt bool) {
	for _, c := range from {
		if c.from != nil && !c.from.Has(cluster) {
			continue
		}
		if c.from == nil && shared {
			doubt = true
			continue
		}
		if hit == nil || c.at > hit.at || c.at == hit.at && c.place() < hit.place() { // the map has no order
			hit = &c
		}
	}
	return hit, doubt && hit == nil
}

// source is a connection.
type source struct{ ID, Name, Type, Tenant string }

// sources returns the clusters and the Backup Servers the caller may use.
func sources(c *api.Call, infra tenant.Infra) (clusters, servers []source, err error) {
	rows, err := c.DB.Query(c.Context(), `SELECT id, name, type, tenant_id FROM "Connection" WHERE type IN ('pve', 'pbs') ORDER BY "createdAt" DESC, id`)
	if err != nil {
		return nil, nil, err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[source])
	if err != nil {
		return nil, nil, err
	}
	ids, every := infra.Connections()
	scope, masked := infra.Mask()
	for _, s := range all {
		switch {
		case !c.Caller.Connections.Has(s.ID):
		case s.Type == "pve" && (every || ids.Has(s.ID)):
			clusters = append(clusters, s)
		case s.Type == "pbs" && (every || masked && scope != nil && len(scope.Backups[s.ID]) > 0 || !masked && s.Tenant == c.Caller.Tenant):
			servers = append(servers, s)
		}
	}
	return clusters, servers, nil
}

// freshness answers GET public/backups: when each guest was backed up last.
func (a *area) freshness(c *api.Call) error {
	if _, err := c.Scope("backup.view"); err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	clusters, servers, err := sources(c, infra)
	if err != nil {
		return err
	}
	scope, masked := infra.Mask()
	grants, err := c.Grants()
	if err != nil {
		return err
	}

	guests := slices.Concat(each(clusters, func(s source) []machineRow {
		// The server reads the cluster. What the caller sees is decided below.
		conn, err := c.Loader.PVE(c.Context(), proxmox.System(authz.DefaultTenant), s.ID)
		var found []row
		if err == nil {
			found, err = pve(c, conn, "/cluster/resources?type=vm", 0)
		}
		if err != nil {
			c.Log.Warn("cannot list the guests of a cluster", "connection", s.ID, "error", err)
		}
		var out []machineRow
		for _, r := range found {
			node, pool := loose.Text(r["node"]), loose.Text(r["pool"])
			kind := map[any]string{"qemu": "vm", "lxc": "ct"}[r["type"]]
			if kind == "" || yes(r["template"]) || masked && !scope.On(s.ID).ShowsGuest(node, pool) ||
				c.Caller.Kind != principal.Token && !tenant.CanGuest(grants, "backup.view", s.ID, node, r) {
				continue
			}
			out = append(out, machineRow{Conn: s.ID, ConnName: s.Name, VMID: loose.Text(r["vmid"]), Kind: kind, Warnings: []string{}})
		}
		return out
	})...)

	warnings, err := a.newest(c, infra, servers, guests)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{row{"guests": append([]machineRow{}, guests...), "warnings": warnings}})
}

// Machine is a guest of a cluster.
type Machine struct {
	Connection, ConnectionName, VMID string
	Container                        bool
}

// Backup is the newest backup of a guest.
type Backup struct {
	At       string `json:"at"`
	Server   string `json:"pbs"` // its name
	Verified bool   `json:"verified"`
}

// Newest returns the newest backup of each guest on the servers the caller may
// use, or nil for one without. The caller must hold backup.view on the guests.
func Newest(c *api.Call, guests []Machine) ([]*Backup, error) {
	infra, err := c.Infra()
	if err != nil {
		return nil, err
	}
	_, servers, err := sources(c, infra)
	if err != nil {
		return nil, err
	}
	rows, out := make([]machineRow, len(guests)), make([]*Backup, len(guests))
	for i, g := range guests {
		rows[i] = machineRow{Conn: g.Connection, ConnName: g.ConnectionName, VMID: g.VMID, Kind: map[bool]string{false: "vm", true: "ct"}[g.Container]}
	}
	if _, err := areaOf(c.Kit).newest(c, infra, servers, rows); err != nil {
		return nil, err
	}
	for i, r := range rows {
		if r.ISO != nil {
			out[i] = &Backup{*r.ISO, *r.ServerName, *r.Verified}
		}
	}
	return out, nil
}

// newest fills in the newest backup of each guest. The warnings are about what it
// could not read.
func (a *area) newest(c *api.Call, infra tenant.Infra, servers []source, guests []machineRow) ([]string, error) {
	scope, masked := infra.Mask()
	warnings := []string{}
	names := make([]string, len(servers))
	for i, s := range servers {
		names[i] = s.ID
	}
	owners, err := ownersOf(c, names)
	if err != nil {
		return nil, err
	}
	type held struct {
		contents
		err error
	}
	best := map[string]map[string]candidate{} // by machine, then by who wrote it
	for i, h := range each(servers, func(s source) held {
		conn, err := c.Loader.PBSUnchecked(c.Context(), s.ID)
		if err != nil {
			return held{err: err}
		}
		found, _, err := a.kept.of(server{Kit: c.Kit, ctx: c.Context(), conn: conn})
		return held{found, err}
	}) {
		s := servers[i]
		if h.err != nil {
			warnings = append(warnings, "["+s.Name+"] "+proxmox.PBSErrorText(h.err))
			continue
		}
		mine := func(store string, ns *string) bool {
			return !masked || slices.ContainsFunc(scope.Backups[s.ID], func(n tenant.Namespace) bool { return n.Datastore == store && (ns == nil || n.Namespace == *ns) })
		}
		for _, w := range h.warnings {
			if mine(w.store, nil) {
				warnings = append(warnings, "["+s.Name+"] "+w.show(!masked))
			}
		}
		for _, b := range h.backups {
			if !mine(b.store, &b.ns) {
				continue
			}
			from := owners[place{s.ID, b.store, b.ns}]
			machine, writers := b.kind+"/"+b.id, strings.Join(sorted(from), ",")
			if best[machine] == nil {
				best[machine] = map[string]candidate{}
			}
			if known, ok := best[machine][writers]; !ok || b.at > known.at {
				best[machine][writers] = candidate{b, s.ID, s.Name, from}
			}
		}
	}

	now := time.Now()
	users := map[string][]machineRow{} // of each id, one guest for each cluster
	for _, g := range guests {
		machine := g.Kind + "/" + g.VMID
		if !slices.ContainsFunc(users[machine], func(o machineRow) bool { return o.Conn == g.Conn }) {
			users[machine] = append(users[machine], g)
		}
	}
	for i := range guests {
		g := &guests[i]
		machine := g.Kind + "/" + g.VMID
		var others []string
		for _, o := range users[machine] {
			if o.Conn != g.Conn {
				others = append(others, o.ConnName)
			}
		}
		hit, doubt := pick(best[machine], g.Conn, len(others) > 0)
		if doubt {
			g.Warnings = append(g.Warnings, fmt.Sprintf("backup group %s is also used by %s: a snapshot outside a vDC-bound PBS namespace carries no cluster provenance, so it is not attributed", machine, strings.Join(others, ", ")))
		}
		if hit != nil {
			age := max(0, now.Unix()-int64(hit.at))
			iso := cmp.Or(hit.iso(), "1970-01-01T00:00:00.000Z")
			g.Time, g.ISO, g.Age, g.Datastore, g.Namespace, g.Server, g.ServerName, g.Size, g.Verified = &hit.at, &iso, &age, &hit.store, &hit.ns, &hit.server, &hit.serverName, &hit.size, &hit.verified
		}
	}
	return warnings, nil
}

func sorted(s tenant.Set) []string {
	out := []string{}
	for name := range s {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// ownersOf tells which clusters write into the namespaces of the vDCs: those of
// the storages of a namespace, or that of its vDC when none is known.
func ownersOf(c *api.Call, servers []string) (map[place]tenant.Set, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT n.pbs_connection_id, n.datastore, n.namespace, coalesce(s.pve_connection_id, v.connection_id)
		FROM vdc_pbs_namespaces n JOIN vdcs v ON v.id = n.vdc_id LEFT JOIN vdc_pbs_pve_storages s ON s.vdc_pbs_namespace_id = n.id
		WHERE n.pbs_connection_id = ANY($1)`, servers)
	if err != nil {
		return nil, err
	}
	out := map[place]tenant.Set{}
	var at place
	var cluster string
	_, err = pgx.ForEachRow(rows, []any{&at.server, &at.store, &at.namespace, &cluster}, func() error {
		if out[at] == nil {
			out[at] = tenant.Set{}
		}
		out[at][cluster] = struct{}{}
		return nil
	})
	return out, err
}
