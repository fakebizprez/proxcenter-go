package nodes

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// backUp starts a backup of some guests.
func backUp(c *api.Call) error {
	id, node := c.Param("id"), c.Param("node")
	if err := c.Can("vm.backup", authz.Node(id, node)); err != nil {
		return err
	}
	in, err := body(c)
	if err != nil {
		return err
	}
	if !loose.Truthy(in["vmid"]) {
		return api.Refuse(http.StatusBadRequest, "VMID is required")
	}
	if !loose.Truthy(in["storage"]) {
		return api.Refuse(http.StatusBadRequest, "Storage is required")
	}
	// Proxmox makes a backup each time a guest is named.
	var vmids []string
	for vmid := range strings.SplitSeq(text(in["vmid"]), ",") {
		if vmid = strings.TrimSpace(vmid); vmid != "" && !slices.Contains(vmids, vmid) {
			vmids = append(vmids, vmid)
		}
	}
	// A grant on the node covers the guests but not where the backup goes.
	storage := text(in["storage"])
	if err := c.Can("vm.backup", authz.Storage(id, storage)); err != nil {
		return err
	}
	r, err := open(c)
	if err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	if infra.Kind == tenant.IaaS {
		if err := r.tenantBackup(infra, in, storage, vmids); err != nil {
			return err
		}
	}
	form := proxmox.Form{{"vmid", strings.Join(vmids, ",")}, {"storage", storage}}
	for _, option := range [][2]string{{"mode", "snapshot"}, {"compress", "zstd"}} {
		if !in.Has(option[0]) {
			in[option[0]] = option[1]
		}
		form.Add(option[0], text(in[option[0]]))
	}
	if loose.Truthy(in["notes"]) {
		form.Add("notes-template", text(in["notes"]))
	}
	result, err := r.send(http.MethodPost, r.at("/vzdump"), form)
	if err != nil {
		return err
	}
	recorded(c, audit.Entry{Action: "backup", Category: "backups", ResourceType: "vm", ResourceID: text(in["vmid"]),
		Details: map[string]any{"node": node, "connectionId": id, "storage": in["storage"], "mode": in["mode"]}})
	return c.JSON(http.StatusOK, map[string]any{"success": true, "data": result, "message": "Backup of VM " + text(in["vmid"]) + " started"})
}

// tenantBackup keeps a backup of an IaaS tenant to its own guests, storages and
// quota.
func (r *request) tenantBackup(infra tenant.Infra, in loose.Object, storage string, vmids []string) error {
	mine := infra.VDC.On(r.id)
	if !mine.Writable.Has(storage) {
		if mine.Storages.Has(storage) {
			return tenant.ReadOnlyLibrary(storage)
		}
		return api.Refuse(http.StatusForbidden, fmt.Sprintf("Storage %q is not authorised for this tenant.", storage))
	}
	if in.Has("all") && text(in["all"]) != "0" {
		return api.Refuse(http.StatusForbidden, `A tenant backup must name its own guests, not "all".`)
	}
	if err := infra.CheckGuests(r.Context(), r.Clusters(), tenant.GuestCheck{Connection: r.id, AnyType: true, AnyNode: true, VMIDs: vmids, AllowMoved: true}); err != nil {
		return err
	}
	return r.backupQuota(storage, len(vmids))
}

var errQuotaUnknown = coded(http.StatusServiceUnavailable, "VDC_QUOTA_UNVERIFIABLE", "The quota of this virtual datacenter cannot be verified right now. Please retry in a moment.")

// backupQuota refuses more backups than the vDC may keep. Only those on the
// Backup Servers of the vDC count.
func (r *request) backupQuota(storage string, adding int) error {
	v, err := r.vdcOf()
	if err != nil || v == nil || v.maxBackups == nil {
		return err
	}
	var counted bool
	err = r.DB.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM vdc_pbs_pve_storages s JOIN vdc_pbs_namespaces n ON n.id = s.vdc_pbs_namespace_id
		WHERE n.vdc_id = $1 AND s.pve_connection_id = $2 AND s.pve_storage_name = $3)`, v.id, r.id, storage).Scan(&counted)
	if err != nil || !counted {
		return err
	}
	pool, err := fetch[Row](r, proxmox.Request{Path: "/pools/" + proxmox.Escape(v.pool)})
	if err != nil {
		r.Log.Warn("cannot read the pool of a vDC for its backup quota", "vdc", v.id, "error", err)
		return errQuotaUnknown
	}
	guests := tenant.Set{}
	for _, m := range rows(pool["members"]) {
		if m["type"] == "qemu" || m["type"] == "lxc" {
			guests[text(m["vmid"])] = struct{}{}
		}
	}
	used, err := r.countBackups(v.id, guests)
	if err != nil {
		r.Log.Warn("cannot count the backups of a vDC for its quota", "vdc", v.id, "error", err)
		return errQuotaUnknown
	}
	if used+adding > *v.maxBackups {
		return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": "Quota exceeded",
			"violations": []string{fmt.Sprintf("Backups: %d/%d used, +%d requested exceeds quota", used, *v.maxBackups, adding)}}}
	}
	return nil
}

// countBackups counts the backups of these guests where the vDC keeps them.
func (r *request) countBackups(vdc string, guests tenant.Set) (int, error) {
	if len(guests) == 0 {
		return 0, nil
	}
	found, err := r.DB.Query(r.Context(), `SELECT pbs_connection_id, datastore, namespace FROM vdc_pbs_namespaces WHERE vdc_id = $1`, vdc)
	if err != nil {
		return 0, err
	}
	type place struct{ Server, Datastore, Namespace string }
	places, err := pgx.CollectRows(found, pgx.RowToStructByPos[place])
	if err != nil {
		return 0, err
	}
	var total atomic.Int64
	errs := make([]error, len(places))
	each(places, func(i int, p place) {
		errs[i] = func() error {
			server, err := r.Loader.PBSUnchecked(r.Context(), p.Server)
			if err != nil {
				return err
			}
			path := "/admin/datastore/" + proxmox.Escape(p.Datastore) + "/snapshots"
			if p.Namespace != "" {
				path += "?ns=" + proxmox.Escape(p.Namespace)
			}
			answer, err := r.Proxmox.PBS(r.Context(), server, proxmox.Request{Path: path})
			if err != nil {
				return err
			}
			var snapshots []Row
			if answer != nil {
				err = json.Unmarshal(answer, &snapshots)
			}
			for _, s := range snapshots {
				if guests.Has(text(s["backup-id"])) {
					total.Add(1)
				}
			}
			return err
		}()
	})
	for _, err := range errs {
		if err != nil {
			return 0, err
		}
	}
	return int(total.Load()), nil
}
