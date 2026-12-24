package guests

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

var snapshotName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

type snapshot struct {
	Name        any `json:"name,omitempty"`
	Description any `json:"description"`
	Time        any `json:"snaptime"` // seconds since 1970, for the browser to format
	Memory      any `json:"vmstate"`
	Parent      any `json:"parent"`
}

// listSnapshots answers GET snapshots, newest first.
func listSnapshots(c *api.Call) error {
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
	rows, err := proxmox.Get[[]object](c.Context(), c.Proxmox, conn, g.path("/snapshot"))
	if err != nil {
		return err
	}
	out := []snapshot{}
	for _, r := range rows {
		if r["name"] != "current" { // stands for the state now
			out = append(out, snapshot{r["name"], either(r["description"], ""), either(r["snaptime"], 0), either(r["vmstate"], false), either(r["parent"], nil)})
		}
	}
	slices.SortStableFunc(out, func(a, b snapshot) int { return cmp.Compare(number(b.Time), number(a.Time)) })
	return c.JSON(http.StatusOK, body(struct {
		Snapshots []snapshot `json:"snapshots"`
		Count     int        `json:"count"`
	}{out, len(out)}))
}

type started struct {
	Success bool            `json:"success"`
	Task    json.RawMessage `json:"upid"`
	Message string          `json:"message"`
}

// create answers POST snapshots.
func (s *snapshots) create(c *api.Call) error {
	g, err := fromKey(c)
	if err != nil {
		return err
	}
	if err := c.Can("vm.snapshot", g.resource()); err != nil {
		return err
	}
	in, err := read(c)
	if err != nil {
		return err
	}
	name := in.String("name")
	if name == "" {
		return api.Refuse(http.StatusBadRequest, "Snapshot name is required")
	}
	if !snapshotName.MatchString(name) {
		return api.Refuse(http.StatusBadRequest, "Invalid snapshot name. Use only letters, numbers, dashes and underscores.")
	}
	conn, err := g.openKeyed(c)
	if err != nil {
		return err
	}
	form := proxmox.Form{{"snapname", name}}
	if v := in["description"]; loose.Truthy(v) {
		form.Add("description", loose.Text(v))
	}
	if in.Has("vmstate") && g.kind != "lxc" {
		memory := "0"
		if loose.Truthy(in["vmstate"]) {
			memory = "1"
		}
		form.Add("vmstate", memory)
	}
	var upid json.RawMessage
	err = s.admit(c, g, conn, name, func() (json.RawMessage, error) {
		var err error
		upid, err = change(c, conn, http.MethodPost, g.path("/snapshot"), form)
		return upid, err
	})
	if err != nil {
		return err
	}
	if err := g.record(c, "snapshot", map[string]any{"snapshotName": name}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, body(started{true, upid, fmt.Sprintf("Snapshot '%s' creation started", name)}))
}

// deleteSnapshot answers DELETE snapshots. With wait=1 it answers once the task
// has ended.
func deleteSnapshot(c *api.Call) error {
	g, err := fromKey(c)
	if err != nil {
		return err
	}
	if err := c.Can("vm.snapshot", g.resource()); err != nil {
		return err
	}
	query := c.R.URL.Query()
	name := query.Get("name")
	if name == "" {
		return api.Refuse(http.StatusBadRequest, "Snapshot name is required")
	}
	if name == "." || name == ".." { // in a path, ".." is the guest itself
		return api.Refuse(http.StatusBadRequest, "Invalid snapshot name")
	}
	conn, err := g.openKeyed(c)
	if err != nil {
		return err
	}
	upid, err := change(c, conn, http.MethodDelete, g.path("/snapshot/"+proxmox.Escape(name)), nil)
	if err != nil {
		return err
	}
	message := "deletion started"
	if query.Get("wait") == "1" {
		message = "deleted"
		if err := c.Proxmox.WaitForTask(c.Context(), conn, g.node, taskID(upid), proxmox.TaskWait{}); err != nil {
			return api.Refuse(http.StatusInternalServerError, err.Error())
		}
	}
	if err := g.record(c, "delete", map[string]any{"snapshotName": name}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, body(started{true, upid, fmt.Sprintf("Snapshot '%s' %s", name, message)}))
}

func taskID(data json.RawMessage) string {
	var id string
	_ = json.Unmarshal(data, &id) // "" when Proxmox started no task
	return id
}

// describeSnapshot answers PUT snapshots/{snapname}.
func describeSnapshot(c *api.Call) error {
	g, name, err := namedSnapshot(c)
	if err != nil {
		return err
	}
	in, err := read(c)
	if err != nil {
		return err
	}
	conn, err := g.openKeyed(c)
	if err != nil {
		return err
	}
	text := ""
	if v := in["description"]; loose.Truthy(v) {
		text = loose.Text(v)
	}
	if _, err := change(c, conn, http.MethodPut, g.path("/snapshot/"+name+"/config"), proxmox.Form{{"description", text}}); err != nil {
		return err
	}
	details := map[string]any{"snapshotName": name}
	if in.Has("description") {
		details["description"] = in["description"]
	}
	if err := g.record(c, "update", details); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, body(struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}{true, fmt.Sprintf("Snapshot '%s' description updated", name)}))
}

// namedSnapshot reads the guest and the snapshot of a path, and checks the
// permission.
func namedSnapshot(c *api.Call) (g guest, name string, err error) {
	if g, err = fromKey(c); err != nil {
		return g, "", err
	}
	if name = c.Param("snapname"); !snapshotName.MatchString(name) {
		return g, "", api.Refuse(http.StatusBadRequest, "Invalid snapshot name")
	}
	return g, name, c.Can("vm.snapshot", g.resource())
}
