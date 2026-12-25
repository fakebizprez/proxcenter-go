package updates

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// theServer is the only node in the run of a Backup Server. No node of a cluster
// can have a name with a space.
const theServer = "backup server"

// pbs asks a Backup Server, or tells it something when body is not nil.
func pbs[T any](ctx context.Context, r *runner, conn proxmox.Connection, path string, body map[string]any) (out T, err error) {
	q := proxmox.Request{Path: "/nodes/localhost" + path}
	if body != nil {
		q.Method, q.Body = http.MethodPost, body
	}
	raw, err := r.Proxmox.PBS(ctx, conn, q)
	if err != nil {
		return out, errors.New(proxmox.PBSErrorText(err))
	}
	return out, json.Unmarshal(raw, &out)
}

func (r *runner) toServer(ctx context.Context, conn proxmox.Connection, command nodessh.Command) (string, error) {
	u, err := url.Parse(conn.BaseURL)
	if err != nil || u.Hostname() == "" || conn.BehindProxy {
		return "", errors.New("the connection does not have the address of the server itself, which SSH needs")
	}
	result, err := r.SSH.Run(ctx, conn.ID, nodessh.Target{Host: u.Hostname()}, command)
	if err == nil && !result.Success {
		err = errors.New(cmp.Or(result.Error, "the command failed"))
	}
	return result.Output, err
}

// uptime is for how many seconds the server runs, as its interface says.
func (r *runner) uptime(ctx context.Context, conn proxmox.Connection) (float64, error) {
	status, err := pbs[tenant.Row](ctx, r, conn, "/status", nil)
	if err != nil {
		return 0, err
	}
	up := number(status["uptime"])
	if up <= 0 {
		return 0, errors.New("the server does not say since when it runs")
	}
	return up, nil
}

// identify makes sure that the machine which answers over SSH is the server that
// answers at the address of the connection: both have run for the same time. It
// returns the version.
func (r *runner) identify(ctx context.Context, conn proxmox.Connection) (version string, err error) {
	up, err := r.uptime(ctx, conn)
	if err != nil {
		return "", err
	}
	out, err := r.shell(ctx, conn, theServer, true, nodessh.Command{Op: nodessh.OpServer, Line: nodessh.ServerCommand, AsAccount: true})
	if err != nil {
		return "", fmt.Errorf("the server cannot be reached over SSH: %w", err)
	}
	f := strings.Fields(out)
	if len(f) < 2 {
		return "", errors.New("the machine that answers over SSH is no Backup Server")
	}
	there, err := strconv.ParseFloat(f[1], 64)
	if err != nil || there-up > drift || up-there > drift {
		return "", errors.New("another machine answers over SSH than at the address of the connection, so nothing was changed")
	}
	return f[0], nil
}

// harmless tasks may be cut off by a restart.
var harmless = []string{"aptupdate", "termproxy", "logrotate", "srvreload"}

// atWork lists what the server does now, such as "backup of vm/100".
func (r *runner) atWork(ctx context.Context, conn proxmox.Connection) ([]string, error) {
	rows, err := pbs[[]tenant.Row](ctx, r, conn, "/tasks?running=1&limit=0", nil)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, row := range rows {
		if kind := loose.Text(row["worker_type"]); !slices.Contains(harmless, kind) {
			out = append(out, strings.TrimSpace(kind+" "+loose.Text(row["worker_id"])))
		}
	}
	return out, nil
}

func leapOfServer(packs []pack) string {
	for _, p := range packs {
		if p.Name == "proxmox-backup-server" && p.Old != "" && major(p.Old) != major(p.New) {
			return p.New
		}
	}
	return ""
}

// server takes a Backup Server through its steps, as one does for a node.
func (j *job) server(ctx context.Context, n *stop) error {
	if n.State == next {
		n.State = checking
	}
	for n.State != finished && n.State != current {
		if err := j.save(ctx); err != nil {
			return err
		}
		var err error
		switch n.State {
		case checking:
			err = j.checkServer(ctx, n)
		case updating:
			err = j.updateServer(ctx, n)
		case restarting:
			err = j.restartServer(ctx, n)
		case settling:
			err = j.settleServer(ctx, n)
		default:
			err = errors.New("the server is in a step this version does not know")
		}
		if err != nil {
			return err
		}
	}
	return j.save(ctx)
}

func (j *job) checkServer(ctx context.Context, n *stop) error {
	version, err := j.identify(ctx, j.conn)
	if err != nil {
		return err
	}
	now, err := j.progress(ctx, j.conn, theServer)
	if err != nil {
		return err
	}
	if now.status == "RUNNING" {
		return errors.New("the server is already installing updates")
	}
	if err := j.refresh(ctx); err != nil {
		return fmt.Errorf("the list of packages cannot be read anew: %w", err)
	}
	packs, err := pbs[[]pack](ctx, j.runner, j.conn, "/apt/update", nil)
	if err != nil {
		return err
	}
	if version := leapOfServer(packs); version != "" {
		return fmt.Errorf("the updates bring Proxmox Backup Server %s, a new main version. That needs Proxmox's own guide", version)
	}
	n.Packages, n.Before = len(packs), version
	if len(packs) == 0 {
		if now.restart && j.Choices.Restart {
			n.State = restarting
			return nil
		}
		j.say(ctx, theServer, "There is nothing to update.")
		n.State = current
		return nil
	}
	j.say(ctx, theServer, "%d packages to update.", len(packs))
	n.State = updating
	return nil
}

// refresh has the server read its lists of packages again.
func (j *job) refresh(ctx context.Context) error {
	task, err := pbs[string](ctx, j.runner, j.conn, "/apt/update", map[string]any{})
	if err != nil {
		return err
	}
	return j.until(ctx, 10*time.Minute, "it takes too long", func() (bool, error) {
		state, err := pbs[tenant.Row](ctx, j.runner, j.conn, "/tasks/"+proxmox.Escape(task)+"/status", nil)
		if err != nil || state["status"] == "running" {
			return false, err
		}
		if exit := loose.Text(state["exitstatus"]); exit != "OK" && !strings.HasPrefix(exit, "WARNINGS") {
			return false, fatal{errors.New(exit)}
		}
		return true, nil
	})
}

// quiet waits until no backup, restore or other task runs.
func (j *job) quiet(ctx context.Context) error {
	told := ""
	return j.until(ctx, j.pace.heal, "the server is still at work", func() (bool, error) {
		at, err := j.atWork(ctx, j.conn)
		if text := strings.Join(at, ", "); err == nil && text != told && text != "" {
			told = text
			j.say(ctx, theServer, "Waiting for: %s.", text)
		}
		return len(at) == 0, err
	})
}

func (j *job) updateServer(ctx context.Context, n *stop) error {
	now, err := j.progress(ctx, j.conn, theServer)
	if err != nil {
		return err
	}
	if now.status != "RUNNING" {
		if err := j.quiet(ctx); err != nil {
			return err
		}
	}
	restart, err := j.packages(ctx, n)
	if err != nil {
		return err
	}
	j.say(ctx, theServer, "The updates are installed.")
	switch n.State = settling; {
	case restart && j.Choices.Restart:
		n.State = restarting
	case restart:
		j.say(ctx, theServer, "The server still has to restart for its new kernel. This run does not do that.")
	}
	return nil
}

func (j *job) restartServer(ctx context.Context, n *stop) error {
	started := func() (int64, error) {
		up, err := j.uptime(ctx, j.conn)
		return time.Now().Unix() - int64(up), err
	}
	again := func() (bool, error) {
		at, err := started()
		return err == nil && at > n.Booted+drift, err
	}
	if n.Booted != 0 {
		if back, err := again(); err == nil && back {
			n.State = settling // it restarted before this run was continued
			return nil
		}
	}
	if _, err := j.identify(ctx, j.conn); err != nil {
		return err
	}
	if err := j.quiet(ctx); err != nil {
		return err
	}
	var err error
	if n.Booted, err = started(); err != nil {
		return err
	}
	if err := j.save(ctx); err != nil {
		return err
	}
	j.say(ctx, theServer, "The server restarts.")
	if _, err := j.shell(ctx, j.conn, theServer, true, nodessh.Command{Op: nodessh.OpReboot, Line: nodessh.RebootCommand()}); err != nil {
		j.say(ctx, theServer, "The answer to the restart was lost: %v", err)
	}
	if err := j.until(ctx, j.pace.boot, "the server has not restarted, or has not come back. Look at its own console", again); err != nil {
		return err
	}
	j.say(ctx, theServer, "The server is back.")
	n.State = settling
	return nil
}

// settleServer waits until every datastore can be used.
func (j *job) settleServer(ctx context.Context, n *stop) error {
	var bad []string
	if err := j.until(ctx, j.pace.osd, "the server does not answer", func() (bool, error) {
		raw, err := j.Proxmox.PBS(ctx, j.conn, proxmox.Request{Path: "/status/datastore-usage"})
		if err != nil {
			return false, errors.New(proxmox.PBSErrorText(err))
		}
		var stores []struct{ Store, Error string }
		if err := json.Unmarshal(raw, &stores); err != nil {
			return false, err
		}
		bad = nil
		for _, s := range stores {
			if s.Error != "" {
				bad = append(bad, s.Store+" ("+s.Error+")")
			}
		}
		return len(bad) == 0, nil
	}); err != nil {
		if len(bad) > 0 {
			return errors.New("datastores cannot be used: " + strings.Join(bad, ", "))
		}
		return err
	}
	version, err := j.identify(ctx, j.conn)
	if err != nil {
		return err
	}
	n.After, n.State = version, finished
	return nil
}

// previewServer tells what a run would meet on a Backup Server.
func (r *runner) previewServer(c *api.Call) error {
	if err := maySee(c); err != nil {
		return err
	}
	conn, err := c.PBS(c.R.URL.Query().Get("connection"))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(c.Context(), time.Minute)
	defer cancel()
	out := struct {
		Version  string   `json:"version"`
		Packages int      `json:"packages"`
		Leap     string   `json:"leap"`
		Restart  bool     `json:"restart"`
		Tasks    []string `json:"tasks"`
		Problem  string   `json:"problem"`
	}{Tasks: []string{}}
	fail := func(err error) {
		if out.Problem == "" {
			out.Problem = sentence(err.Error())
		}
	}
	if out.Version, err = r.identify(ctx, conn); err != nil {
		fail(err)
	} else if p, err := r.progress(ctx, conn, theServer); err != nil {
		fail(err)
	} else {
		out.Restart = p.restart
	}
	if packs, err := pbs[[]pack](ctx, r, conn, "/apt/update", nil); err != nil {
		fail(err)
	} else {
		out.Packages, out.Leap = len(packs), leapOfServer(packs)
	}
	if at, err := r.atWork(ctx, conn); err != nil {
		fail(err)
	} else {
		out.Tasks = at
	}
	return c.JSON(http.StatusOK, map[string]any{"data": out})
}
