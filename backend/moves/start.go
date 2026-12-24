package moves

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
)

// names reads a mapping of a request.
func names(v any) (map[string]string, bool) {
	in, ok := v.(map[string]any)
	out := map[string]string{}
	for from, to := range in {
		to, _ := to.(string)
		ok = ok && idForm.MatchString(from) && idForm.MatchString(to)
		out[from] = to
	}
	return out, ok
}

type moveOrder struct {
	target string
	mapping
	online bool
}

func readOrder(r io.Reader) (o moveOrder, ok bool, err error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return o, false, err
	}
	var in object
	if json.Unmarshal(data, &in) != nil || in == nil {
		return o, false, nil
	}
	o.target, _ = in["targetVdcId"].(string)
	var ok1, ok2 bool
	o.Storages, ok1 = names(in["storageMap"])
	if o.Bridges, ok2 = names(in["bridgeMap"]); in["bridgeMap"] == nil {
		ok2 = true
	}
	o.online = in["online"] != false
	return o, ok1 && ok2 && idForm.MatchString(o.target), nil
}

func blocked(blockers []blocker) error {
	return &api.Refusal{Status: http.StatusConflict, Body: object{"error": "The move is blocked", "code": "MOVE_BLOCKED", "blockers": blockers}}
}

// move answers POST move-vdc. The copy goes on after the answer.
func (mv *mover) move(c *api.Call) error {
	r, err := requestOf(c)
	if err != nil {
		return err
	}
	order, ok, err := readOrder(c.R.Body)
	if err != nil {
		return err
	}
	if !ok {
		return api.Refuse(http.StatusBadRequest, "targetVdcId, storageMap and bridgeMap are required")
	}
	p, blockers, err := mv.planOf(c, r, order.target, order.mapping, order.online)
	if p != nil {
		defer func() { p.hold.Release() }() // what goes on takes the hold with it
	}
	if err != nil {
		return plain(c, err)
	}
	if len(blockers) > 0 {
		return blocked(blockers)
	}
	p.online = order.online && p.running
	// From here on the work goes on when the caller leaves.
	own := later(c)
	c.R = c.R.WithContext(context.WithoutCancel(c.Context()))
	id, err := mv.store(c, p)
	if err != nil {
		return plain(c, err)
	}
	status := "copying"
	if p.running && !p.online {
		status = "stopping"
		held := p.hand()
		go mv.guarded(own, id, func() {
			defer held.hold.Release()
			if mv.launch(own, held, id, true) == nil {
				mv.follow(own, id)
			}
		})
	} else {
		if err := mv.launch(c, p, id, false); err != nil {
			return plain(c, err)
		}
		held := p.hand()
		go mv.guarded(own, id, func() {
			defer held.hold.Release()
			mv.follow(own, id)
		})
	}
	return c.JSON(http.StatusAccepted, object{"data": object{"moveId": id, "status": status, "targetVdc": place{p.target.id, p.target.name}, "online": p.online}})
}

// guarded runs work after the answer. One that breaks off leaves the move to
// the job that takes up moves.
func (mv *mover) guarded(c *api.Call, id string, work func()) {
	defer func() {
		if p := recover(); p != nil {
			c.Log.Error("following a move broke off", "move", id, "panic", p)
		}
	}()
	work()
}

// hand gives the plan, with what it holds, to work that goes on.
func (p *plan) hand() *plan {
	own, held := *p, *p.hold
	own.hold = &held
	*p.hold = quota.Hold{}
	return &own
}

// store writes the row of a move. It looks once more whether another move
// stands against it, one request at a time for each tenant.
func (mv *mover) store(c *api.Call, p *plan) (string, error) {
	id, at := ids.Nano(21), now()
	origin := "tenant"
	if p.provider {
		origin = "provider"
	}
	err := c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(c.Context(), `SELECT pg_advisory_xact_lock(hashtextextended('vdc-move:' || $1, 0))`, p.home.tenant); err != nil {
			return err
		}
		b, err := busy(c.Context(), tx, p.machine, p.rules)
		if err != nil {
			return err
		}
		if b != nil {
			return blocked([]blocker{*b})
		}
		_, err = tx.Exec(c.Context(), insertMove, id, p.home.tenant, p.name, p.vmid, p.vmid, p.conn, p.node, p.home.id, p.target.conn, p.landing, p.target.id,
			p.Storages, p.Bridges, p.online, true, origin, "queued", nil, c.Caller.Email, mv.holder, at)
		return err
	})
	return id, err
}

const insertMove = `INSERT INTO vdc_moves (id, tenant_id, guest_name, vmid, target_vmid, source_connection_id, source_node, source_vdc_id, target_connection_id, target_node, target_vdc_id,
	storage_map, bridge_map, online, delete_source, origin, status, upid, requested_by, holder, heartbeat_at, created_at, updated_at)
	VALUES ($1, $2, nullif($3, ''), $4::int, $5::int, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, nullif($19, ''), $20, $21, $21, $21)`

const (
	stopFor   = 120 * time.Second
	stopEvery = 3 * time.Second
	// A cluster can take long to start a copy, longer than for another change.
	startFor = 30 * time.Second
)

var errChanged = errors.New("The VM configuration changed after the checks. The VM was not moved, start the move again") //nolint:staticcheck // shown to users

// launch starts the copy, and stores how that went.
func (mv *mover) launch(c *api.Call, p *plan, id string, stopFirst bool) error {
	form, conn, err := mv.prepare(c, p, id, stopFirst)
	if err != nil {
		return mv.notStarted(c, p, id, err)
	}
	if !mv.mine(c, id) {
		return coded(http.StatusBadGateway, "MOVE_START_FAILED", "The copy could not start. The VM was not moved.")
	}
	since := time.Now().Add(-30 * time.Second)
	data, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: http.MethodPost, Path: p.path("/remote_migrate"), Body: form, Timeout: startFor})
	task := taskOf(data)
	if err == nil && task == "" {
		err = errors.New("Proxmox did not start the copy") //nolint:staticcheck // shown to users
	}
	if err != nil {
		state := notStarted
		if !refused(err) && !neverSent(err) {
			task, state = findCopy(c, conn, p.node, p.vmid, landing{p.landing, p.vmid}, since, 3, 2*time.Second)
		}
		if state == notStarted && !lost(err) {
			return mv.notStarted(c, p, id, err)
		}
	}
	if task != "" {
		_, stored := c.DB.Exec(c.Context(), `UPDATE vdc_moves SET status = 'copying', upid = $2, heartbeat_at = $3, updated_at = $3 WHERE id = $1`, id, task, now())
		if stored == nil {
			return nil
		}
		c.Log.Error("cannot store the task of a move", "move", id, "task", task, "error", stored)
		err = errors.New("the database did not answer")
	}
	// It may run. The row stays, and the job that takes up moves looks again.
	mv.beat(c, id)
	p.hold.Settle(c.Kit, conn, p.node, "", &proxmox.ConnError{Sent: true})
	message := "Proxmox did not confirm the copy; the move is checked again and followed if it started."
	if p.provider {
		message = "Proxmox did not confirm the copy (" + err.Error() + "); the move is checked again and followed if it started."
	}
	return coded(http.StatusBadGateway, "MOVE_START_UNCONFIRMED", message)
}

// lost reports whether a request got no answer, and may have worked. A copy can
// start long after that, so not finding it at once proves nothing.
func lost(err error) bool {
	var e *proxmox.ConnError
	return errors.As(err, &e) && e.Sent
}

func neverSent(err error) bool {
	var e *proxmox.ConnError
	return errors.As(err, &e) && !e.Sent
}

// notStarted ends a move that did not begin.
func (mv *mover) notStarted(c *api.Call, p *plan, id string, why error) error {
	mv.fail(c, id, why.Error())
	if errors.Is(why, errChanged) {
		return coded(http.StatusConflict, "GUEST_CHANGED", why.Error())
	}
	message := "The copy could not start. The VM was not moved."
	if p.provider {
		message = "The copy could not start: " + why.Error()
	}
	return coded(http.StatusBadGateway, "MOVE_START_FAILED", message)
}

// prepare does what comes before the copy. Nothing has moved when it fails.
func (mv *mover) prepare(c *api.Call, p *plan, id string, stopFirst bool) (form proxmox.Form, conn proxmox.Connection, err error) {
	conn = p.at
	if stopFirst {
		if err := mv.stop(c, p, id); err != nil {
			return nil, conn, err
		}
	}
	to, err := open(c, p.target.conn, c.Caller.Tenant)
	if err != nil {
		return nil, conn, err
	}
	end, err := endpointOf(c, to, p.landing)
	if err != nil {
		return nil, conn, err
	}
	storages, err := pairs(p.Storages)
	if err != nil {
		return nil, conn, err
	}
	bridges, err := pairs(p.Bridges)
	if err != nil {
		return nil, conn, err
	}
	form = proxmox.Form{{"target-endpoint", end.text}, {"target-storage", storages}, {"target-vmid", p.vmid}}
	if bridges != "" {
		form.Add("target-bridge", bridges)
	}
	if p.online {
		form.Add("online", "1")
	}
	form.Add("delete", "1")
	if p.rules.Bandwidth > 0 {
		form.Add("bwlimit", strconv.Itoa(p.rules.Bandwidth*1024))
	}
	config, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, p.path("/config"))
	if err == nil && !p.shape.same(inspect(config)) {
		err = errChanged
	}
	return form, conn, err
}

// stop shuts the machine down before it is copied.
func (mv *mover) stop(c *api.Call, p *plan, id string) error {
	form := proxmox.Form{{"forceStop", "1"}, {"timeout", strconv.Itoa(int(stopFor.Seconds()))}}
	task, err := change(c, p.at, http.MethodPost, p.path("/status/shutdown"), form)
	if err != nil {
		return err
	}
	for start := time.Now(); time.Since(start) < stopFor+time.Minute; {
		time.Sleep(stopEvery)
		mv.beat(c, id)
		if !strings.HasPrefix(task, "UPID:") {
			break
		}
		state, err := proxmox.Get[object](c.Context(), c.Proxmox, p.at, "/nodes/"+proxmox.Escape(p.node)+"/tasks/"+proxmox.Escape(task)+"/status")
		if err != nil || state == nil || state["status"] == "stopped" {
			break
		}
	}
	state, _ := proxmox.Get[object](c.Context(), c.Proxmox, p.at, p.path("/status/current"))
	if state["status"] != "stopped" {
		return errors.New("The VM did not stop") //nolint:staticcheck // shown to users
	}
	return nil
}

// taskOf reads the task that Proxmox answers with, "" when it is none.
func taskOf(data json.RawMessage) string {
	var task string
	if json.Unmarshal(data, &task) != nil || !strings.HasPrefix(task, "UPID:") {
		return ""
	}
	return task
}

// copyState is what is known of a copy whose answer was lost.
type copyState int

const (
	unknown copyState = iota
	notStarted
	started
)

type landing struct{ node, vmid string }

// copyWithin is how long after the request a task can still be its copy.
const copyWithin = 15 * time.Minute

var tunnelLine = regexp.MustCompile(`remote: started tunnel worker 'UPID:([^:']+):[^']*?:qmtunnel:([0-9]+):`)

// findCopy looks for a copy in the tasks of a node. Its log says where it goes.
func findCopy(c *api.Call, conn proxmox.Connection, node, vmid string, to landing, since time.Time, times int, every time.Duration) (task string, state copyState) {
	seconds := since.Unix()
	path := "/nodes/" + proxmox.Escape(node) + "/tasks"
	for i := range times {
		if i > 0 {
			time.Sleep(every)
		}
		rows, err := list(c, conn, fmt.Sprintf("%s?vmid=%s&typefilter=qmigrate&source=all&since=%d&limit=20", path, vmid, seconds))
		if err != nil {
			continue
		}
		began := func(r object) float64 { n, _ := loose.Numeric(r["starttime"]); return n }
		rows = slices.DeleteFunc(rows, func(r object) bool {
			upid, _ := r["upid"].(string)
			at := began(r)
			return r["type"] != "qmigrate" || loose.Text(r["id"]) != vmid || upid == "" || at < float64(seconds) || at > float64(seconds)+copyWithin.Seconds()
		})
		slices.SortStableFunc(rows, func(a, b object) int { return int(began(b) - began(a)) })
		open := false
		for _, r := range rows {
			upid := loose.Text(r["upid"])
			lines, err := list(c, conn, path+"/"+proxmox.Escape(upid)+"/log?start=0&limit=10")
			if err != nil {
				open = true
				break
			}
			switch goesTo(lines, to) {
			case started:
				return upid, started
			case unknown:
				open = true
			}
		}
		if !open {
			state = notStarted
		}
	}
	return "", state
}

// goesTo reads from the log of a copy whether it is the one to a place.
func goesTo(lines []object, to landing) copyState {
	said := false
	for _, l := range lines {
		text := loose.Text(l["t"])
		if m := tunnelLine.FindStringSubmatch(text); m != nil {
			if m[1] == to.node && m[2] == to.vmid {
				return started
			}
			return notStarted
		}
		said = said || text != "no content"
	}
	if !said {
		return unknown
	}
	return notStarted
}
