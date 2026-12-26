package walls

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// order is what a person wants of a wall. A part that is missing stays as it is.
type order struct {
	Spoofing *struct {
		On    *bool    `json:"on"`
		Extra *[]extra `json:"extra"`
	} `json:"spoofing"`
	Seen string `json:"seen"`
}

func readOrder(r *http.Request) (o order, err error) {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&o); err != nil || d.More() {
		return o, bad("The request body is not what a wall can be changed with")
	}
	if o.Spoofing == nil || o.Spoofing.On == nil && o.Spoofing.Extra == nil {
		return o, bad("Say what should change")
	}
	return o, nil
}

// switches returns the first protection as somebody wants it, or nil.
func (o order) switches() *bool {
	if o.Spoofing == nil {
		return nil
	}
	return o.Spoofing.On
}

// aim goes on as if the wall were as somebody wants it, and returns how it is to
// be. extra is nil when those addresses stay as they are.
func (w *work) aim(o order) (want settings, extra []claim, err error) {
	if w.row != nil {
		want = w.row.settings
	}
	is, _ := w.managed(w.Config)
	if on := o.switches(); on != nil {
		if *on && !want.Spoofing && !is {
			return want, nil, conflict("NOT_MANAGED", "No card of this guest is on a network whose addresses are managed here, so there is nothing to hold it to", nil)
		}
		want.Spoofing = *on
	}
	if o.Spoofing != nil && o.Spoofing.Extra != nil {
		if len(*o.Spoofing.Extra) > 0 && !want.Spoofing {
			return want, nil, bad("Extra addresses only count for a guest that is held to its own ones. Switch that on as well")
		}
		if extra, err = w.wanted(*o.Spoofing.Extra); err != nil {
			return want, nil, err
		}
		extra = append([]claim{}, extra...)
		w.swap(extra)
	}
	return want, extra, nil
}

// conflict refuses a change with a code, and with how the guest is.
func conflict(code, message string, a any) error {
	body := map[string]any{"error": message, "code": code}
	if a != nil {
		body["data"] = a
	}
	return &api.Refusal{Status: http.StatusConflict, Body: body}
}

func (d *desk) update(c *api.Call) error {
	g, err := d.guestOf(c, manage)
	if err != nil {
		return err
	}
	o, err := readOrder(c.R)
	if err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	if on := o.switches(); on != nil && !*on && infra.Kind == tenant.IaaS {
		return api.Refuse(http.StatusForbidden, "Only your provider can switch this off, because it protects the other guests of the network")
	}
	// What was begun is finished, also when the client leaves.
	ctx := context.WithoutCancel(c.Context())
	w, err := d.open(ctx, g)
	if err != nil {
		return err
	}
	want, _, err := w.aim(o)
	if err != nil {
		return err
	}
	var stops []string
	if want.Spoofing {
		stops = w.stops(ctx) // which may take long, so nobody waits for it
	}
	free, done := d.hold(g)
	defer done()
	if w, err = d.open(ctx, g); err != nil {
		return err
	}
	want, extra, err := w.aim(o)
	if err != nil {
		return err
	}
	q := w.ask(want.Spoofing, stops)
	if name := w.foreign(); name != "" {
		return conflict("LIST_IN_THE_WAY", inTheWay{name}.Error(), nil)
	}
	if o.Seen != q.Seen && (o.Seen != "" || len(q.Wakes) > 0) {
		if err := w.stored(ctx); err != nil {
			return err
		}
		a, err := w.answer(c, q)
		if err != nil {
			return err
		}
		message := "More would change than the wall itself. Look at it first"
		if o.Seen != "" {
			message = "Something has changed since you looked. Look at it again"
		}
		return conflict("LOOK_FIRST", message, a)
	}

	kept := false
	switch {
	case want.Spoofing:
		err = w.raise(ctx, q.Wakes, extra, true, free)
	case w.row == nil:
	case w.needed():
		if err = w.write(ctx, `spoofing = false`); err == nil {
			err = w.disown(ctx)
		}
		if free(); err == nil {
			err = w.put(ctx, false, false)
		}
	default:
		free()
		kept = w.keepsFirewall()
		if err = w.takeAway(ctx); err == nil {
			err = w.forget(ctx)
		}
	}
	if err != nil {
		return err
	}
	if _, err := c.Audit.Record(ctx, audit.Entry{Action: "walls.update", Category: "firewall", ResourceType: g.Kind, ResourceID: g.number(), ResourceName: nameIn(g.Kind, w.Config),
		Details: map[string]any{"connectionId": g.Conn.ID, "node": g.Node, "spoofing": want.Spoofing, "extra": shown(g, w.claims), "changes": q.Changes, "wakes": q.Wakes}}); err != nil {
		return err
	}
	if w, err = d.open(ctx, w.g); err != nil {
		return err
	}
	a, err := w.answer(c, w.ask(true, nil))
	if err != nil {
		return err
	}
	if kept {
		a.Problems = append(a.Problems, staysOn)
	}
	return c.JSON(http.StatusOK, data{a})
}

// disown forgets the addresses that a guest had only for the first protection.
func (w *work) disown(ctx context.Context) error {
	if _, err := w.k.DB.Exec(ctx, `DELETE FROM guest_wall_addresses WHERE connection_id = $1 AND vmid = $2 AND who_kind IN ('`+Person+`', '`+Itself+`')`, w.g.Conn.ID, w.g.VMID); err != nil {
		return fmt.Errorf("give back the addresses of a guest: %w", err)
	}
	return w.stored(ctx)
}

// raise puts the wall of a guest up, or puts it right. agreed is what else takes
// effect, and extra are its extra addresses, or nil when they stay. Without all it
// only changes the lists. free is called when nobody else has to wait any more.
func (w *work) raise(ctx context.Context, agreed []string, extra []claim, all bool, free func()) error {
	before := w.row
	if err := w.adopt(ctx, agreed); err != nil {
		return err
	}
	err := w.claimOwn(ctx, w.Config)
	if err == nil && extra != nil {
		err = w.setExtras(ctx, extra)
	}
	if err != nil && extra != nil {
		// Without them the wall would cut off what a person wants to go on.
		return errors.Join(err, w.revert(context.WithoutCancel(ctx), before))
	}
	if free(); err == nil {
		err = w.forgetOwn(ctx, w.Config)
	}
	if err == nil {
		err = w.put(ctx, true, all)
	}
	return w.finish(ctx, err)
}

// adopt stores that a guest is to have a wall. What is stored of another guest that
// had the number goes.
func (w *work) adopt(ctx context.Context, agreed []string) error {
	identity := marked.Identity(w.Config)
	if w.row != nil && w.row.another(w.g.Kind, identity) {
		if err := w.forget(ctx); err != nil {
			return err
		}
	}
	if agreed == nil {
		agreed = []string{}
	}
	if _, err := w.k.DB.Exec(ctx, `INSERT INTO guest_walls (connection_id, vmid, kind, name, identity, spoofing, agreed, state, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, true, $6, '`+waiting+`', $7, $7)
		ON CONFLICT (connection_id, vmid) DO UPDATE SET name = excluded.name, identity = coalesce(nullif(excluded.identity, ''), guest_walls.identity), spoofing = true, agreed = excluded.agreed, state = excluded.state, problem = '', gone_at = NULL, updated_at = excluded.updated_at`,
		w.g.Conn.ID, w.g.VMID, w.g.Kind, nameIn(w.g.Kind, w.Config), identity, agreed, now()); err != nil {
		return fmt.Errorf("store the wall of a guest: %w", err)
	}
	return w.stored(ctx)
}

// revert forgets what adopt has stored, before anything was changed.
func (w *work) revert(ctx context.Context, before *row) error {
	if before == nil {
		return w.forget(ctx)
	}
	return w.write(ctx, `spoofing = $4, agreed = $5, state = $6, problem = $7`, before.Spoofing, before.Agreed, before.State, before.Problem)
}

// finish stores how it went. After a failure the job goes on.
func (w *work) finish(ctx context.Context, err error) error {
	if err != nil {
		return errors.Join(err, w.write(ctx, `problem = $4`, problem(err)))
	}
	return w.write(ctx, `state = '`+held+`', problem = '', up_at = coalesce(up_at, $3)`)
}
