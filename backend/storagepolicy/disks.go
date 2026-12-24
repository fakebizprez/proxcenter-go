package storagepolicy

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/provision"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// dataDisk matches the disks a policy limits.
var dataDisk = regexp.MustCompile(`^(scsi|virtio|ide|sata)\d+$`)

// guest is a virtual machine in the pool of a vDC that has the policy.
type guest struct {
	VMID   int    `json:"vmid"`
	Name   string `json:"name"`
	Node   string `json:"node"`
	Status string `json:"vmstatus"`
}

func (g guest) config() string {
	return "/nodes/" + proxmox.Escape(g.Node) + "/qemu/" + strconv.Itoa(g.VMID) + "/config"
}

// members lists the virtual machines a policy covers. Without a vDC that has
// the policy, conn is empty and there are none.
func members(c *api.Call, p Policy) (conn proxmox.Connection, out []guest, err error) {
	rows, _ := c.DB.Query(c.Context(), `SELECT DISTINCT v.pve_pool_name FROM vdc_storage_policies a JOIN vdcs v ON v.id = a.vdc_id WHERE a.policy_id = $1 ORDER BY 1`, p.ID)
	pools, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(pools) == 0 {
		return conn, nil, err
	}
	// The cluster may belong to a tenant, and only its policy is at stake.
	if conn, err = c.Loader.PVE(c.Context(), proxmox.System(authz.DefaultTenant), p.Connection); err != nil {
		return conn, nil, err
	}
	at := map[int]int{}
	for _, name := range pools {
		pool, err := proxmox.Get[struct {
			Members []map[string]any `json:"members"`
		}](c.Context(), c.Proxmox, conn, "/pools/"+proxmox.Escape(name))
		if err != nil {
			return conn, nil, fmt.Errorf("read the pool %s: %w", name, err)
		}
		for _, m := range pool.Members {
			id, ok := loose.Whole(m["vmid"])
			if m["type"] != "qemu" || !ok {
				continue
			}
			g := guest{VMID: id, Name: fmt.Sprintf("VM %d", id), Node: loose.Text(m["node"]), Status: "stopped"}
			if m["name"] != nil {
				g.Name = loose.Text(m["name"])
			}
			if m["status"] != nil {
				g.Status = loose.Text(m["status"])
			}
			if i, twice := at[id]; twice {
				out[i] = g
				continue
			}
			at[id] = len(out)
			out = append(out, g)
		}
	}
	return conn, out, nil
}

type disk struct {
	Key    string   `json:"key"`
	IOPSRd *float64 `json:"iopsRd"`
	IOPSWr *float64 `json:"iopsWr"`
	MBpsRd *float64 `json:"mbpsRd"`
	MBpsWr *float64 `json:"mbpsWr"`
	InSync bool     `json:"inSync"`
}

// lines returns the lines of the data disks in a configuration, by key.
func lines(config map[string]json.RawMessage) (keys []string, line map[string]string) {
	line = map[string]string{}
	for key, raw := range config {
		var text string
		if dataDisk.MatchString(key) && json.Unmarshal(raw, &text) == nil {
			line[key] = text
		}
	}
	return slices.Sorted(maps.Keys(line)), line
}

func disks(c *api.Call) error {
	p, err := find(c, c.DB, "")
	if err != nil {
		return err
	}
	type vm struct {
		guest
		Error bool   `json:"error,omitempty"`
		Disks []disk `json:"disks"`
	}
	conn, covered, err := members(c, p)
	if err != nil {
		return err
	}
	out := []vm{}
	for _, g := range covered {
		config, err := proxmox.Get[map[string]json.RawMessage](c.Context(), c.Proxmox, conn, g.config())
		if err != nil {
			c.Log.Warn("cannot read the disks of a guest", "vmid", g.VMID, "error", err)
			out = append(out, vm{g, true, []disk{}})
			continue
		}
		found := []disk{}
		keys, line := lines(config)
		for _, key := range keys {
			d, ok := provision.ParseDrive(line[key])
			if !ok || d.Storage != p.Storage {
				continue
			}
			limit := func(name string) *float64 {
				for _, o := range d.Options {
					if n, ok := loose.Numeric(o[1]); o[0] == name && ok && !math.IsInf(n, 0) {
						return &n
					}
				}
				return nil
			}
			at := disk{Key: key, IOPSRd: limit("iops_rd"), IOPSWr: limit("iops_wr"), MBpsRd: limit("mbps_rd"), MBpsWr: limit("mbps_wr")}
			at.InSync = same(at.IOPSRd, p.IOPSRd) && same(at.IOPSWr, p.IOPSWr) && same(at.MBpsRd, p.MBpsRd) && same(at.MBpsWr, p.MBpsWr)
			found = append(found, at)
		}
		if len(found) > 0 {
			out = append(out, vm{g, false, found})
		}
	}
	return c.JSON(http.StatusOK, data{map[string]any{"vms": out}})
}

func same(has *float64, want *int) bool {
	if has == nil || want == nil {
		return has == nil && want == nil
	}
	return *has == float64(*want)
}

// limit writes the limits of the policies on the disks of a guest and returns
// which disks it changed.
func limit(c *api.Call, conn proxmox.Connection, g guest, policies map[string]tenant.StoragePolicy) ([]string, error) {
	config, err := proxmox.Get[map[string]json.RawMessage](c.Context(), c.Proxmox, conn, g.config())
	if err != nil {
		return nil, err
	}
	form, changed := proxmox.Form{}, []string{}
	keys, line := lines(config)
	for _, key := range keys {
		if limited := guests.WithLimits(line[key], policies); limited != line[key] {
			form.Add(key, limited)
			changed = append(changed, key)
		}
	}
	if len(changed) == 0 {
		return changed, nil
	}
	_, err = c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: http.MethodPut, Path: g.config(), Body: form})
	return changed, err
}

// apply writes the limits of a policy on every disk it covers, and tells how it
// goes, one line of JSON for each guest. It goes on when the caller leaves.
func apply(c *api.Call) error {
	p, err := find(c, c.DB, "")
	if err != nil {
		return err
	}
	conn, covered, err := members(c, p)
	if err != nil {
		return err
	}
	c.W.Header().Set("Content-Type", "application/x-ndjson")
	if conn.ID == "" {
		_ = send(c.W, start{"start", 0})
		_ = send(c.W, done{Type: "done"})
		return nil
	}
	// As in Node, one row says that it began and another what came of it.
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "apply", Category: "storage", ResourceType: "storage_policy", ResourceID: p.ID, Details: map[string]any{
		"route": c.R.URL.EscapedPath(), "method": c.R.Method, "httpStatus": http.StatusOK, "params": map[string]string{"id": p.Connection, "policyId": p.ID}, "query": map[string]any{},
	}}); err != nil {
		return err
	}
	// Someone who stops reading does not stop the work.
	_ = http.NewResponseController(c.W).SetWriteDeadline(time.Now().Add(time.Minute))
	_ = send(c.W, start{"start", len(covered)})
	policies := map[string]tenant.StoragePolicy{p.Storage: {ID: p.ID, Name: p.Name, IOPSRd: p.IOPSRd, IOPSWr: p.IOPSWr, MBpsRd: p.MBpsRd, MBpsWr: p.MBpsWr}}
	end := done{Type: "done"}
	for i, g := range covered {
		at := step{Type: "vm", Index: i, Total: len(covered), guest: g, Disks: []string{}, Status: "unchanged"}
		changed, err := limit(c, conn, g, policies)
		switch {
		case err != nil:
			c.Log.Warn("cannot limit the disks of a guest", "vmid", g.VMID, "error", err)
			at.Status, at.Message = "error", err.Error()
			end.Errors++
		case len(changed) > 0:
			at.Status, at.Disks = "updated", changed
			end.Updated++
		default:
			end.Unchanged++
		}
		_ = http.NewResponseController(c.W).SetWriteDeadline(time.Now().Add(time.Minute))
		_ = send(c.W, at)
	}
	status := audit.Success
	if end.Errors > 0 {
		status = audit.Failure
	}
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "update", Category: "settings", ResourceType: "storage-policy", ResourceID: p.ID, ResourceName: p.Name, Status: status,
		Details: map[string]any{"connectionId": p.Connection, "applied": true, "updated": end.Updated, "errors": end.Errors}}); err != nil {
		c.Log.Error("cannot write the audit row of an applied policy", "policy", p.ID, "error", err)
	}
	_ = send(c.W, end)
	return nil
}

// The lines of the stream.
type (
	start struct {
		Type  string `json:"type"`
		Total int    `json:"total"`
	}
	step struct {
		Type  string `json:"type"`
		Index int    `json:"index"`
		Total int    `json:"total"`
		guest
		Disks   []string `json:"disks"`
		Status  string   `json:"status"`
		Message string   `json:"message,omitempty"`
	}
	done struct {
		Type      string `json:"type"`
		Updated   int    `json:"updated"`
		Unchanged int    `json:"unchanged"`
		Errors    int    `json:"errors"`
	}
)
