package vdc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// errAway is for a vDC whose pool cannot be read.
var errAway = errors.New("the pool cannot be read")

// number is a number that Proxmox may write as text. Anything else is 0.
type number float64

func (n *number) UnmarshalJSON(b []byte) error {
	f, err := strconv.ParseFloat(strings.Trim(string(b), `"`), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		f = 0
	}
	*n = number(f)
	return nil
}

func (n number) String() string { return strconv.FormatFloat(float64(n), 'f', -1, 64) }

// guest is a VM or container in the pool of a vDC.
type guest struct {
	Type    string `json:"type"`
	VMID    number `json:"vmid"`
	Node    string `json:"node"`
	MaxCPU  number `json:"maxcpu"`
	MaxMem  number `json:"maxmem"`
	MaxDisk number `json:"maxdisk"`
}

func (g guest) path() string {
	return "/nodes/" + proxmox.Escape(g.Node) + "/" + g.Type + "/" + g.VMID.String()
}

func contentPath(node, storage string) string {
	return "/nodes/" + proxmox.Escape(node) + "/storage/" + proxmox.Escape(storage) + "/content"
}

const mb = 1 << 20

func toMB(bytes float64) float64 { return loose.Round(bytes/mb, 0) }

// atOnce is how many requests go to a cluster at the same time. A Proxmox VE
// node has few workers, and people use them too.
const atOnce = 16

// each runs f for every item, a few at a time.
func each[T any](items []T, f func(int, T)) {
	var (
		work sync.WaitGroup
		slot = make(chan struct{}, atOnce)
	)
	for i, item := range items {
		slot <- struct{}{}
		work.Go(func() {
			defer func() { <-slot }()
			f(i, item)
		})
	}
	work.Wait()
}

// refreshUsage counts what the guests of a vDC use and keeps the figures.
// What cannot be read counts for nothing, except a disk, which then counts as
// large as the list of guests says.
//
// Node also takes guests that no longer exist out of the pool. This runs in a
// GET, which changes nothing in Proxmox (docs/security-fixes.md).
//
// It fails with errAway when the pool cannot be read, and leaves the figures of
// before: an empty pool would say that the vDC uses nothing. Node writes that.
func refreshUsage(ctx context.Context, c *api.Kit, v Details) error {
	conn, err := c.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), v.Connection)
	if err != nil {
		return err
	}
	pve := func(path string, out any) bool {
		data, err := c.Proxmox.PVE(ctx, conn, proxmox.Request{Path: path})
		if err == nil && data != nil {
			err = json.Unmarshal(data, out)
		}
		if err != nil {
			c.Log.Warn("cannot read a part of what a vDC uses", "vdc", v.ID, "path", path, "error", err)
		}
		return err == nil
	}

	guests, ok := poolGuests(pve, v.Pool)
	if !ok {
		return errAway
	}
	var (
		cpus, ram, disk float64
		snapshots       int
		sizes           = make([]float64, len(guests))
		saved           = make([]int, len(guests))
		vmids           = make([]string, len(guests))
	)
	each(guests, func(i int, g guest) {
		sizes[i] = guestDisks(pve, g)
		var list []struct{ Name string }
		if pve(g.path()+"/snapshot", &list) {
			for _, s := range list {
				if s.Name != "current" {
					saved[i]++
				}
			}
		}
	})
	for i, g := range guests {
		cpus += float64(g.MaxCPU)
		ram += toMB(float64(g.MaxMem))
		disk += toMB(sizes[i])
		snapshots += saved[i]
		vmids[i] = g.VMID.String()
	}

	stores, err := meteredStorages(ctx, c.DB, v)
	if err != nil {
		return err
	}
	byStorage := map[string]float64{}
	if len(guests) > 0 {
		for _, s := range stores {
			if used, ok := storageUsed(pve, guests[0].Node, s, vmids); ok {
				byStorage[s] = used
			}
		}
	}
	backups, err := countBackups(ctx, c, v.ID, vmids)
	if err != nil {
		return err
	}
	_, err = c.DB.Exec(ctx, `INSERT INTO vdc_usage_cache (id, vdc_id, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_snapshots, used_backups, used_storage_by_storage, last_synced_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (vdc_id) DO UPDATE SET used_vcpus = excluded.used_vcpus, used_ram_mb = excluded.used_ram_mb, used_storage_mb = excluded.used_storage_mb, used_vms = excluded.used_vms,
			used_snapshots = excluded.used_snapshots, used_backups = excluded.used_backups, used_storage_by_storage = excluded.used_storage_by_storage, last_synced_at = excluded.last_synced_at`,
		ids.UUID(), v.ID, int(cpus), int(ram), int(disk), len(guests), snapshots, backups, byStorage, time.Now().UTC().Truncate(time.Millisecond))
	return err
}

type reading func(path string, out any) bool

// poolGuests lists the guests of a pool. A pool can still name a guest that was
// deleted, which the list of the cluster shows.
func poolGuests(pve reading, pool string) (guests []guest, ok bool) {
	var p struct{ Members []guest }
	ok = pve("/pools/"+proxmox.Escape(pool), &p)
	guests = slices.DeleteFunc(p.Members, func(g guest) bool { return g.Type != "qemu" && g.Type != "lxc" })
	var alive []guest
	if len(guests) == 0 || !pve("/cluster/resources?type=vm", &alive) {
		return guests, ok
	}
	return slices.DeleteFunc(guests, func(g guest) bool {
		return !slices.ContainsFunc(alive, func(a guest) bool { return a.Type == g.Type && a.VMID == g.VMID })
	}), ok
}

// meteredStorages are the storages whose use is counted apart: the primary one
// and those of the storage policies.
func meteredStorages(ctx context.Context, db authz.Querier, v Details) ([]string, error) {
	rows, err := db.Query(ctx, `SELECT p.storage_id FROM vdc_storage_policies vp JOIN storage_policies p ON p.id = vp.policy_id WHERE vp.vdc_id = $1`, v.ID)
	if err != nil {
		return nil, err
	}
	policies, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	var out []string
	if v.PrimaryStorage != nil && *v.PrimaryStorage != "" {
		out = append(out, *v.PrimaryStorage)
	}
	for _, s := range policies {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

// storageUsed is how many MB the disks of these guests take on a storage.
func storageUsed(pve reading, node, storage string, vmids []string) (float64, bool) {
	var volumes []struct {
		Content    string
		VMID, Size number
	}
	if !pve(contentPath(node, storage), &volumes) {
		return 0, false
	}
	total := 0.0
	for _, vol := range volumes {
		if (vol.Content == "images" || vol.Content == "rootdir") && slices.Contains(vmids, vol.VMID.String()) {
			total += float64(vol.Size)
		}
	}
	return toMB(total), true
}

var (
	vmDisk      = regexp.MustCompile(`^((scsi|virtio|ide|sata)\d+|efidisk0|tpmstate0)$`)
	ctDisk      = regexp.MustCompile(`^(rootfs|mp\d+)$`)
	detached    = regexp.MustCompile(`^unused\d+$`)
	noDisk      = regexp.MustCompile(`^(none|cdrom)$|:iso/|(?i:\.iso)$`)
	proxmoxSize = regexp.MustCompile(`(?i)^(\d+(?:\.\d+)?)(?:([KMGT])(?:iB)?)?$`)
)

// guestDisks is how many bytes the disks of a guest take, detached ones
// included.
func guestDisks(pve reading, g guest) float64 {
	least := float64(g.MaxDisk)
	var config map[string]any
	if g.Node == "" || !pve(g.path()+"/config", &config) || config == nil {
		return least
	}
	extra := 0.0
	for key, value := range config {
		text, isText := value.(string)
		volume, _, _ := strings.Cut(text, ",")
		if volume = strings.TrimSpace(volume); !isText || !detached.MatchString(key) || volume == "" {
			continue
		}
		storage, _, _ := strings.Cut(volume, ":")
		var info struct{ Size number }
		if pve(contentPath(g.Node, storage)+"/"+proxmox.Escape(volume), &info) {
			extra += float64(info.Size)
		}
	}
	return max(AttachedDisks(config, g.Type), least) + extra
}

// AttachedDisks adds up the sizes in the configuration of a guest.
func AttachedDisks(config map[string]any, guestType string) float64 {
	total := 0.0
	for key, value := range config {
		text, isText := value.(string)
		if !isText {
			continue
		}
		if guestType == "lxc" {
			if !ctDisk.MatchString(key) {
				continue
			}
		} else if volume, _, _ := strings.Cut(text, ","); !vmDisk.MatchString(key) || noDisk.MatchString(strings.TrimSpace(volume)) {
			continue
		}
		total += driveSize(text)
	}
	return total
}

// driveSize reads the size option of a drive, in bytes.
func driveSize(drive string) float64 {
	for option := range strings.SplitSeq(drive, ",") {
		if text, ok := strings.CutPrefix(option, "size="); ok {
			m := proxmoxSize.FindStringSubmatch(strings.TrimSpace(text))
			if m == nil {
				return 0
			}
			n, _ := strconv.ParseFloat(m[1], 64)
			power := strings.Index(" KMGT", strings.ToUpper(m[2]))
			if m[2] == "" {
				power = 0
			}
			return loose.Round(n*math.Pow(1024, float64(power)), 0)
		}
	}
	return 0
}

// countBackups counts the backups of these guests where the vDC keeps them. A
// server that does not answer counts for nothing.
func countBackups(ctx context.Context, c *api.Kit, id string, vmids []string) (int, error) {
	if len(vmids) == 0 {
		return 0, nil
	}
	rows, err := c.DB.Query(ctx, `SELECT pbs_connection_id, datastore, namespace FROM vdc_pbs_namespaces WHERE vdc_id = $1 ORDER BY id`, id)
	if err != nil {
		return 0, err
	}
	type place struct{ Server, Datastore, Namespace string }
	places, err := pgx.CollectRows(rows, pgx.RowToStructByPos[place])
	if err != nil {
		return 0, err
	}
	found := make([]int, len(places))
	each(places, func(i int, p place) {
		n, err := func() (n int, err error) {
			conn, err := c.Loader.PBSUnchecked(ctx, p.Server)
			if err != nil {
				return 0, err
			}
			path := "/admin/datastore/" + proxmox.Escape(p.Datastore) + "/snapshots"
			if p.Namespace != "" {
				path += "?ns=" + url.QueryEscape(p.Namespace)
			}
			answer, err := c.Proxmox.PBS(ctx, conn, proxmox.Request{Path: path})
			if err != nil {
				return 0, err
			}
			var snapshots []struct {
				ID any `json:"backup-id"`
			}
			if json.Unmarshal(answer, &snapshots) != nil {
				return 0, nil
			}
			for _, s := range snapshots {
				if slices.Contains(vmids, fmt.Sprint(s.ID)) {
					n++
				}
			}
			return n, nil
		}()
		if err != nil {
			c.Log.Warn("cannot count the backups of a vDC", "vdc", id, "server", p.Server, "datastore", p.Datastore, "error", err)
		}
		found[i] = n
	})
	total := 0
	for _, n := range found {
		total += n
	}
	return total, nil
}
