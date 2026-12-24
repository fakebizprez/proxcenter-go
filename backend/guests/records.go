package guests

import (
	"cmp"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

type task struct {
	ID           any     `json:"upid,omitempty"`
	Type         any     `json:"type"`
	Status       string  `json:"status"`
	Text         *string `json:"statusText"`
	Start        any     `json:"starttime"`
	End          any     `json:"endtime"`
	Duration     any     `json:"duration"`
	DurationText *string `json:"durationFormatted"`
	User         any     `json:"user"`
	Node         any     `json:"node"`
}

// tasks answers GET tasks: the last 50 of the guest, newest first.
func tasks(c *api.Call) error {
	g, err := fromKey(c)
	if err != nil {
		return err
	}
	if err := c.Can("vm.view", g.resource()); err != nil {
		return err
	}
	conn, err := g.openKeyed(c)
	if err != nil {
		return err
	}
	rows, err := proxmox.Get[[]object](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(g.node)+"/tasks?vmid="+g.vmid+"&limit=50")
	if err != nil {
		return err
	}
	// The status can name the other node of a migration.
	hidden, err := c.Loader.HiddenHosts(c.Context(), c.Caller.Tenant)
	if err != nil {
		return err
	}
	out := make([]task, len(rows))
	for i, r := range rows {
		t := task{ID: r["upid"], Type: either(r["type"], "unknown"), Status: "running", Start: either(r["starttime"], 0), End: either(r["endtime"], nil),
			User: either(r["user"], "-"), Node: either(r["node"], g.node)}
		if s := loose.Text(r["status"]); s != "" {
			switch {
			case s == "OK":
				t.Status = "success"
			case strings.HasPrefix(s, "WARNINGS"):
				t.Status = "warning"
			default:
				t.Status = "error"
			}
			s = proxmox.HideHosts(s, hidden)
			t.Text = &s
		}
		start, ok1 := r["starttime"].(float64)
		end, ok2 := r["endtime"].(float64)
		if ok1 && ok2 && start != 0 && end != 0 {
			text := duration(end - start)
			t.Duration, t.DurationText = end-start, &text
		}
		out[i] = t
	}
	slices.SortStableFunc(out, func(a, b task) int { return cmp.Compare(number(b.Start), number(a.Start)) })
	return c.JSON(http.StatusOK, body(struct {
		Tasks []task `json:"tasks"`
		Count int    `json:"count"`
	}{out, len(out)}))
}

// either is v || otherwise in JavaScript.
func either(v, otherwise any) any {
	if loose.Truthy(v) {
		return v
	}
	return otherwise
}

func number(v any) float64 { n, _ := loose.Numeric(v); return n }

func duration(seconds float64) string {
	hours, minutes := math.Floor(seconds/3600), math.Floor(seconds/60)
	switch {
	case seconds < 60:
		return fmt.Sprintf("%vs", seconds)
	case seconds < 3600:
		return fmt.Sprintf("%vm %vs", minutes, seconds-60*minutes)
	}
	return fmt.Sprintf("%vh %vm", hours, minutes-60*hours)
}

// feature answers GET features: whether a container supports a feature, such as
// snapshots. A virtual machine always does.
func feature(c *api.Call) error {
	g, err := fromKey(c)
	if err != nil {
		return err
	}
	if err := c.Can("vm.view", g.resource()); err != nil {
		return err
	}
	name := c.R.URL.Query().Get("feature")
	if name == "" {
		return api.Refuse(http.StatusBadRequest, "feature query param is required")
	}
	type answer struct {
		Has bool `json:"hasFeature"`
	}
	if g.kind != "lxc" {
		return c.JSON(http.StatusOK, body(answer{true}))
	}
	conn, err := g.openKeyed(c)
	if err != nil {
		return err
	}
	found, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/feature?feature="+proxmox.Escape(name)))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, body(answer{loose.Truthy(found["hasFeature"])}))
}

var (
	diskKey   = regexp.MustCompile(`^(?:(?:scsi|virtio|ide|sata|efidisk|tpmstate|unused|mp)[0-9]+|rootfs)$`)
	unusedKey = regexp.MustCompile(`^unused[0-9]+$`)
)

// volumeOf returns the volume of a drive line, or "".
func volumeOf(line any) string {
	s, _ := line.(string)
	head, _, _ := strings.Cut(s, ",")
	head = strings.TrimSpace(head)
	for _, name := range []string{"file=", "volume="} {
		if rest, ok := strings.CutPrefix(head, name); ok {
			return rest
		}
	}
	return head
}

// diskReferences answers GET disk/snapshot-refs: the snapshots that still use a
// disk. Proxmox refuses to move or delete such a disk.
func diskReferences(c *api.Call) error {
	g, disk := fromPath(c), c.R.URL.Query().Get("disk")
	if !diskKey.MatchString(disk) {
		return api.Refuse(http.StatusBadRequest, "Invalid disk")
	}
	conn, err := g.allowed(c, "vm.config.hardware")
	if err != nil {
		return err
	}
	config, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/config"))
	if err != nil {
		return err
	}
	var data struct {
		Volume    *string  `json:"volid"`
		Snapshots []string `json:"snapshots"`
	}
	data.Snapshots = []string{}
	if volume := volumeOf(config[disk]); volume != "" {
		data.Volume = &volume
		snapshots, err := g.snapshotConfigs(c, conn)
		if err != nil {
			return err
		}
		for _, s := range snapshots {
			for key, line := range s.config {
				if diskKey.MatchString(key) && !unusedKey.MatchString(key) && volumeOf(line) == volume {
					data.Snapshots = append(data.Snapshots, s.name)
					break
				}
			}
		}
	}
	return c.JSON(http.StatusOK, body(data))
}
