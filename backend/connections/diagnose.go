package connections

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// finding is one line of a diagnostic report. Status is ok, warn, error or skip.
type finding struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Label    string `json:"label"`
	Status   string `json:"status"`
	Message  string `json:"message"`
	Detail   string `json:"detail,omitempty"`
	Took     int64  `json:"durationMs"`
}

type report struct {
	Connection string         `json:"connectionId"`
	Type       string         `json:"type"`
	Checks     []finding      `json:"checks"`
	Summary    map[string]int `json:"summary"`
	At         web.Time       `json:"ranAt"`
	Took       int64          `json:"durationMs"`
}

const patience = 10 * time.Second

// examine runs one look at a connection, which gets ten seconds. What fails is a
// finding, so that the others still show.
func examine(ctx context.Context, f finding, look func(context.Context, *finding) error) finding {
	start := time.Now()
	ctx, stop := context.WithTimeout(ctx, patience)
	defer stop()
	f.Status = "ok"
	if err := look(ctx, &f); err != nil {
		f.Status, f.Message, f.Detail = "error", err.Error(), ""
		if ctx.Err() == context.DeadlineExceeded {
			f.Message = fmt.Sprintf("timed out after %dms", patience.Milliseconds())
		}
	}
	f.Took = time.Since(start).Milliseconds()
	return f
}

// sshAccess opens the stored SSH credentials. A key counts whatever the chosen
// method is, and a password only without one. What cannot be opened is left out.
func sshAccess(c *api.Call, r row) nodessh.Access {
	open := func(sealed *string) string {
		if text(sealed) == "" {
			return ""
		}
		plain, err := c.Keys.Decrypt(*sealed)
		if err != nil {
			c.Log.Warn("cannot open a stored SSH credential", "connection", r.ID, "error", err)
		}
		return plain
	}
	a := nodessh.Access{Connection: r.ID, Port: r.SSHPort, User: cmp.Or(r.SSHUser, "root")}
	switch {
	case !r.SSH:
	case text(r.SSHKey) != "":
		a.Key, a.Passphrase = open(r.SSHKey), open(r.SSHPassword)
	default:
		a.Password = open(r.SSHPassword)
	}
	return a
}

// diagnose reports on the health of a connection. It changes nothing on it.
func diagnose(c *api.Call) error {
	ctx, id, start := c.Context(), c.Param("id"), time.Now()
	r, found := find(ctx, c.DB, id, "")
	if found != nil && !errors.Is(found, proxmox.ErrNotFound) {
		return found
	}
	// The refusal comes first, so that nobody learns which ids exist.
	permission, on := view, authz.Connection(id)
	if r.Type == "pbs" {
		permission, on = "backup.view", authz.Resource{Kind: authz.KindPBS, ID: id}
	}
	if err := c.Can(permission, on); err != nil {
		return err
	}
	if found != nil {
		return api.Refuse(http.StatusNotFound, "Connection not found")
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	if infra.Kind != tenant.Provider && !(infra.Kind == tenant.MSP && infra.Owned.Has(id)) {
		return api.Refuse(http.StatusForbidden, "Diagnostics are available to the provider or the owning MSP tenant")
	}
	out := report{Connection: id, Type: r.Type, Summary: map[string]int{"ok": 0, "warn": 0, "error": 0, "skip": 0}, At: web.Time{Time: start}}
	switch r.Type {
	case "pve":
		conn, err := c.PVE(id)
		if err != nil {
			return err
		}
		out.Checks = diagnosePVE(c, conn, r, c.Can(manage, authz.Connection(id)) == nil)
	case "pbs":
		conn, err := c.PBS(id)
		if err != nil {
			return err
		}
		out.Checks = diagnosePBS(ctx, c.Proxmox, conn)
	default:
		out.Checks = []finding{examine(ctx, finding{ID: "ext.network", Category: "network", Label: "API host reachability"}, reachable(r.BaseURL))}
	}
	for _, f := range out.Checks {
		out.Summary[f.Status]++
	}
	out.Took = time.Since(start).Milliseconds()
	return c.JSON(http.StatusOK, out)
}

// together runs looks at the same time and keeps their order.
func together(looks ...func() finding) []finding {
	out := make([]finding, len(looks))
	var work sync.WaitGroup
	for i, look := range looks {
		work.Go(func() { out[i] = look() })
	}
	work.Wait()
	return out
}

func diagnosePVE(c *api.Call, conn proxmox.Connection, r row, manages bool) []finding {
	ctx := c.Context()
	get := func(ctx context.Context, path string) (any, error) {
		return proxmox.Get[any](ctx, c.Proxmox, conn, path)
	}
	list := func(ctx context.Context, path string) ([]object, error) {
		v, err := get(ctx, path)
		return objects(v), err
	}

	var target *nodessh.Endpoint
	if r.SSH {
		// The first node that is up stands for all of them.
		if nodes, err := list(ctx, "/nodes"); err == nil && len(nodes) > 0 {
			at := max(0, slices.IndexFunc(nodes, func(n object) bool { return n["status"] == "online" }))
			if name, _ := nodes[at]["node"].(string); name != "" {
				if e, err := c.SSHNodes.Endpoint(ctx, nodessh.Connection{ID: r.ID, BaseURL: conn.BaseURL, BehindProxy: conn.BehindProxy, SSHPort: r.SSHPort}, name); err == nil {
					target = &e
				}
			}
		}
	}

	out := together(
		func() finding {
			return examine(ctx, finding{ID: "pve.network", Category: "network", Label: "API reachability and version"}, func(ctx context.Context, f *finding) error {
				v, err := get(ctx, "/version")
				if err != nil {
					return err
				}
				version := versionOf(v)
				f.Message = "Connected to PVE " + version
				first, _, _ := strings.Cut(version, ".")
				if major, err := strconv.Atoi(first); err == nil && major > 0 && major < 7 {
					f.Status, f.Detail = "warn", "PVE 7+ is recommended for full ProxCenter support."
				}
				return nil
			})
		},
		func() finding {
			return examine(ctx, finding{ID: "pve.auth", Category: "auth", Label: "API token permissions"}, func(ctx context.Context, f *finding) error {
				var failed []string
				for _, path := range []string{"/access/permissions", "/cluster/resources"} {
					if _, err := get(ctx, path); err != nil {
						failed = append(failed, path)
					}
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				switch len(failed) {
				case 0:
					f.Message = "Token has read access to cluster APIs."
				case 1:
					f.Status, f.Message, f.Detail = "warn", "Token has partial read access.", "Could not read: "+failed[0]
				default:
					f.Status, f.Message, f.Detail = "error", "Token lacks read access.", "Failed paths: "+strings.Join(failed, ", ")
				}
				return nil
			})
		},
		func() finding {
			return examine(ctx, finding{ID: "pve.storage", Category: "storage", Label: "Cluster storage health"}, func(ctx context.Context, f *finding) error {
				storages, err := list(ctx, "/cluster/resources?type=storage")
				if err != nil {
					return err
				}
				judgeStorages(f, storages)
				return nil
			})
		},
		func() finding { return diagnoseSSH(c, r, target, manages) },
	)
	cluster := []finding{examine(ctx, finding{ID: "pve.cluster", Category: "cluster", Label: "Cluster quorum and node health"}, func(ctx context.Context, f *finding) error {
		status, err := list(ctx, "/cluster/status")
		if err != nil {
			return err
		}
		judgeCluster(f, status)
		return nil
	})}
	if r.HasCeph {
		cluster = append(cluster, examine(ctx, finding{ID: "pve.ceph", Category: "cluster", Label: "Ceph health"}, func(ctx context.Context, f *finding) error {
			v, err := get(ctx, "/cluster/ceph/status")
			if err != nil {
				return err
			}
			judgeCeph(f, v)
			return nil
		}))
	}
	return slices.Insert(out, 2, cluster...)
}

// objects returns the objects of a list.
func objects(v any) (out []object) {
	all, _ := v.([]any)
	for _, v := range all {
		if o, ok := v.(object); ok {
			out = append(out, o)
		}
	}
	return out
}

func versionOf(v any) string {
	o, _ := v.(object)
	return cmp.Or(loose.Text(o["version"]), "unknown")
}

// yes reports whether Proxmox says yes, which it does with 1 or true.
func yes(v any) bool { return v == 1.0 || v == true }

func judgeCluster(f *finding, status []object) {
	var cluster object
	total, online := 0, 0
	for _, e := range status {
		switch e["type"] {
		case "cluster":
			if cluster == nil {
				cluster = e
			}
		case "node":
			total++
			if yes(e["online"]) {
				online++
			}
		}
	}
	if cluster == nil {
		f.Message, f.Detail = "Standalone node (no cluster)", fmt.Sprintf("%d node(s)", total)
		return
	}
	name := loose.Text(cluster["name"])
	f.Detail = fmt.Sprintf("%d/%d nodes online.", online, total)
	switch {
	case !yes(cluster["quorate"]):
		f.Status, f.Message = "error", fmt.Sprintf(`Cluster "%s" has lost quorum.`, name)
	case online < total:
		f.Status, f.Message = "warn", fmt.Sprintf(`Cluster "%s" quorate but %d node(s) offline.`, name, total-online)
	default:
		f.Message = fmt.Sprintf(`Cluster "%s" is quorate.`, name)
	}
}

func judgeCeph(f *finding, v any) {
	o, _ := v.(object)
	health, _ := o["health"].(object)
	status := loose.Text(health["status"])
	checks, _ := health["checks"].(object)
	var named []string
	for code, v := range checks {
		check, _ := v.(object)
		summary, _ := check["summary"].(object)
		message := loose.Text(summary["message"])
		if summary["message"] == nil {
			message = loose.Text(check["message"])
		}
		if message != "" {
			code += ": " + message
		}
		named = append(named, code)
	}
	slices.SortFunc(named, loose.Compare)
	switch detail := strings.Join(named, "; "); status {
	case "HEALTH_OK":
		f.Message = "Ceph health is OK."
	case "HEALTH_WARN":
		f.Status, f.Message, f.Detail = "warn", "Ceph health warning.", detail
	case "HEALTH_ERR":
		f.Status, f.Message, f.Detail = "error", "Ceph health error.", cmp.Or(detail, status)
	default:
		f.Status, f.Message = "warn", fmt.Sprintf(`Ceph health status: "%s"`, cmp.Or(status, "unknown"))
	}
}

// fill sorts a storage by how full it is into one of two lists.
func fill(name string, used, total float64, high, full *[]string) {
	if total <= 0 {
		return
	}
	part := used / total
	line := fmt.Sprintf("%s (%v%%)", name, math.Round(part*100))
	switch {
	case part > 0.95:
		*full = append(*full, line)
	case part > 0.85:
		*high = append(*high, line)
	}
}

func judgeStorages(f *finding, storages []object) {
	var inactive, high, full []string
	for _, s := range storages {
		name := cmp.Or(loose.Text(s["storage"]), loose.Text(s["id"]), "?")
		if status := loose.Text(s["status"]); status != "" && status != "active" && status != "available" {
			inactive = append(inactive, name)
			continue
		}
		used, _ := loose.Numeric(s["disk"])
		total, _ := loose.Numeric(s["maxdisk"])
		fill(name, used, total, &high, &full)
	}
	switch {
	case len(full) > 0:
		f.Status, f.Message = "error", fmt.Sprintf("%d storage(s) critically full (>95%%).", len(full))
		f.Detail = fmt.Sprintf("Full: %s. Total storages: %d.", strings.Join(full, ", "), len(storages))
	case len(inactive) > 0 || len(high) > 0:
		var parts []string
		if len(inactive) > 0 {
			parts = append(parts, "Inactive: "+strings.Join(inactive, ", "))
		}
		if len(high) > 0 {
			parts = append(parts, "High usage (>85%): "+strings.Join(high, ", "))
		}
		f.Status, f.Message = "warn", "Storage warnings detected."
		f.Detail = fmt.Sprintf("%s. Total storages: %d.", strings.Join(parts, ". "), len(storages))
	default:
		f.Message = fmt.Sprintf("All %d storage(s) healthy.", len(storages))
	}
}

// diagnoseSSH logs in to a node, which keeps the key of an unknown host for an
// operator to confirm. So it is for those who may manage the connection.
func diagnoseSSH(c *api.Call, r row, target *nodessh.Endpoint, manages bool) finding {
	f := finding{ID: "pve.ssh", Category: "ssh", Label: "SSH connectivity", Status: "skip"}
	if !r.SSH {
		f.Message = "SSH not enabled for this connection."
		return f
	}
	if !manages {
		f.Message = "SSH connectivity check requires the connection.manage permission."
		return f
	}
	return examine(c.Context(), f, func(ctx context.Context, f *finding) error {
		if target == nil {
			f.Status, f.Message = "skip", "No SSH host resolved; skipping SSH check."
			return nil
		}
		a := sshAccess(c, r)
		a.Host, a.Port = target.Host, target.Port
		got, err := c.SSH.RunAs(ctx, a, nodessh.Command{Op: nodessh.OpTest, Line: nodessh.HostnameCommand, Timeout: 8 * time.Second})
		if err != nil {
			c.Log.Error("cannot check SSH", "connection", r.ID, "error", err)
			return errors.New(loginError(err))
		}
		if got.Success {
			f.Message = "SSH reachable (hostname: " + got.Output + ")."
		} else {
			f.Status, f.Message, f.Detail = "error", "SSH connection failed.", got.Error
		}
		return nil
	})
}

func diagnosePBS(ctx context.Context, client *proxmox.Client, conn proxmox.Connection) []finding {
	get := func(ctx context.Context, path string) (v any, err error) {
		raw, err := client.PBS(ctx, conn, proxmox.Request{Path: path})
		if err == nil && raw != nil {
			err = json.Unmarshal(raw, &v)
		}
		return v, err
	}
	return together(
		func() finding {
			return examine(ctx, finding{ID: "pbs.network", Category: "network", Label: "PBS API reachability and version"}, func(ctx context.Context, f *finding) error {
				v, err := get(ctx, "/version")
				f.Message = "Connected to PBS " + versionOf(v)
				return err
			})
		},
		func() finding {
			return examine(ctx, finding{ID: "pbs.auth", Category: "auth", Label: "PBS API token permissions"}, func(ctx context.Context, f *finding) error {
				_, err := get(ctx, "/admin/datastore")
				f.Message = "Token has read access to datastores."
				return err
			})
		},
		func() finding {
			return examine(ctx, finding{ID: "pbs.datastore", Category: "datastore", Label: "PBS datastore health"}, func(ctx context.Context, f *finding) error {
				v, err := get(ctx, "/admin/datastore")
				if err != nil {
					return err
				}
				stores := objects(v)
				var high, full, unread []string
				for _, s := range stores {
					name := cmp.Or(loose.Text(s["store"]), loose.Text(s["name"]), "?")
					v, err := get(ctx, "/admin/datastore/"+proxmox.Escape(name)+"/status")
					if err != nil {
						unread = append(unread, name)
						continue
					}
					status, _ := v.(object)
					used, _ := loose.Numeric(status["used"])
					total, _ := loose.Numeric(status["total"])
					fill(name, used, total, &high, &full)
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				judgeDatastores(f, len(stores), high, full, unread)
				return nil
			})
		},
	)
}

func judgeDatastores(f *finding, count int, high, full, unread []string) {
	total, failed := fmt.Sprintf("Total: %d.", count), ""
	if len(unread) > 0 {
		failed = "Status fetch failed for: " + strings.Join(unread, ", ") + "."
	}
	join := func(parts ...string) string {
		return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), " ")
	}
	switch {
	case len(full) > 0:
		f.Status, f.Message = "error", fmt.Sprintf("%d datastore(s) critically full (>95%%).", len(full))
		f.Detail = join("Full: "+strings.Join(full, ", ")+".", total, failed)
	case len(high) > 0:
		f.Status, f.Message = "warn", fmt.Sprintf("%d datastore(s) above 85%% usage.", len(high))
		f.Detail = join("High: "+strings.Join(high, ", ")+".", failed, total)
	case len(unread) > 0:
		f.Status, f.Message = "warn", fmt.Sprintf("Status fetch failed for %d datastore(s).", len(unread))
		f.Detail = join(failed, total)
	default:
		f.Message = fmt.Sprintf("All %d datastore(s) healthy.", count)
	}
}

// reachable opens a connection to a hypervisor of another kind and closes it.
func reachable(baseURL string) func(context.Context, *finding) error {
	return func(ctx context.Context, f *finding) error {
		if baseURL == "" {
			f.Status, f.Message = "skip", "No base URL configured; cannot determine the endpoint to probe."
			return nil
		}
		u, err := url.Parse(baseURL)
		if err != nil || u.Scheme == "" {
			f.Status, f.Message, f.Detail = "skip", "Base URL could not be parsed; skipping reachability check.", "Configured value: "+baseURL
			return nil
		}
		port := u.Port()
		if port == "" {
			port = map[bool]string{true: "80", false: "443"}[u.Scheme == "http"]
		}
		address := net.JoinHostPort(u.Hostname(), port)
		conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
		if err != nil {
			return dialError(err, u.Hostname()+":"+port)
		}
		_ = conn.Close()
		f.Message = "Reachable at " + u.Hostname() + ":" + port
		f.Detail = "TCP connectivity confirmed. Deep API diagnostics are not available for migration-source hypervisors."
		return nil
	}
}

// dialError words a failed connection as Node does.
func dialError(err error, address string) error {
	var name *net.DNSError
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return errors.New("timed out connecting to " + address)
	case errors.As(err, &name):
		return errors.New("getaddrinfo ENOTFOUND " + name.Name)
	case errors.Is(err, syscall.ECONNREFUSED):
		return errors.New("connect ECONNREFUSED " + address)
	case errors.Is(err, syscall.EHOSTUNREACH):
		return errors.New("connect EHOSTUNREACH " + address)
	}
	return err
}
