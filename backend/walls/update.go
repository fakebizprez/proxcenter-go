package walls

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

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
	Outbound *outbound `json:"outbound"`
	Seen     string    `json:"seen"`
	Look     bool      `json:"look"` // only say what would change
}

type outbound struct {
	Blocked *bool           `json:"blocked"`
	DNS     json.RawMessage `json:"dns"` // null is not the same as missing
	Allowed *[]way          `json:"allowed"`
}

func readOrder(r io.Reader) (o order, err error) {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(&o); err != nil || d.More() {
		return o, bad("The request body is not what a wall can be changed with")
	}
	if (o.Spoofing == nil || o.Spoofing.On == nil && o.Spoofing.Extra == nil) && (o.Outbound == nil || o.Outbound.Blocked == nil && o.Outbound.DNS == nil && o.Outbound.Allowed == nil) {
		return o, bad("Say what should change")
	}
	return o, nil
}

// orderIn reads an order from the query of a GET, such as ?outbound.blocked=true. Each value
// is what the body of a PUT has there. It returns nil when there is none.
func orderIn(q url.Values) (*order, error) {
	body := map[string]map[string]json.RawMessage{}
	for name := range q {
		part, field, _ := strings.Cut(name, ".")
		if part != "spoofing" && part != "outbound" || name == "outbound" { // which is the short form, see show
			continue
		}
		if body[part] == nil {
			body[part] = map[string]json.RawMessage{}
		}
		body[part][field] = json.RawMessage(q.Get(name))
	}
	if len(body) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, bad("The query is not what a wall can be changed with")
	}
	o, err := readOrder(bytes.NewReader(raw))
	o.Look = true
	return &o, err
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
func (w *work) aim(ctx context.Context, c *api.Call, o order) (want settings, extra []claim, err error) {
	want = w.has()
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
		if extra, err = w.wanted(ctx, c, *o.Spoofing.Extra); err != nil {
			return want, nil, err
		}
		extra = append([]claim{}, extra...)
		w.swap(extra)
	}
	if o.Outbound == nil {
		return want, extra, nil
	}
	if o.Outbound.Blocked != nil {
		want.Blocked = *o.Outbound.Blocked
	}
	if raw := o.Outbound.DNS; raw != nil {
		var typed []string
		if err := json.Unmarshal(raw, &typed); err != nil {
			return want, nil, bad("The name servers are a list of addresses, or null for those of the guest")
		}
		if want.DNS = nil; typed != nil {
			if want.DNS, err = readServers(typed); err != nil {
				return want, nil, err
			}
		}
	}
	if o.Outbound.Allowed != nil {
		if want.Allowed, err = readWays(*o.Outbound.Allowed); err != nil {
			return want, nil, err
		}
	}
	if !want.Blocked {
		if len(want.DNS) > 0 && o.Outbound.DNS != nil || len(want.Allowed) > 0 && o.Outbound.Allowed != nil {
			return want, nil, bad("Name servers and allowed destinations only count while outbound traffic is blocked. Switch that on as well")
		}
		want.DNS, want.Allowed = nil, nil
		return want, extra, nil
	}
	if want.DNS == nil {
		if err := w.askNode(ctx); err != nil {
			return want, nil, err
		}
	}
	return want, extra, w.mayBlock(want, w.has().Blocked)
}

// conflict refuses a change with a code, and with how the guest is.
func conflict(code, message string, a any) error {
	body := map[string]any{"error": message, "code": code}
	if a != nil {
		body["data"] = a
	}
	return &api.Refusal{Status: http.StatusConflict, Body: body}
}

// told is how the guest is, after aim, with what an order would change.
func (w *work) told(c *api.Call, q question) (answer, error) {
	if err := w.stored(context.WithoutCancel(c.Context())); err != nil {
		return answer{}, err
	}
	return w.answer(c, q)
}

func (d *desk) update(c *api.Call) error {
	g, err := d.guestOf(c, manage)
	if err != nil {
		return err
	}
	o, err := readOrder(c.R.Body)
	if o.Look {
		audit.HasRow(c.Context()) // it needs none
	}
	if err != nil {
		return err
	}
	return d.carryOut(c, g, o)
}

// carryOut does what somebody ordered, or only says what that would change.
func (d *desk) carryOut(c *api.Call, g Guest, o order) error {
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
	want, _, err := w.aim(ctx, c, o)
	if err != nil {
		return err
	}
	var stops []string
	if want.Spoofing {
		stops = w.stops(ctx) // which may take long, so nobody waits for it
	}
	if o.Look {
		if name := w.foreign(); name != "" {
			return conflict("LIST_IN_THE_WAY", inTheWay{name}.Error(), nil)
		}
		a, err := w.told(c, w.ask(want, stops))
		if err != nil {
			return err
		}
		return c.JSON(http.StatusOK, data{a})
	}
	w, free, done, err := d.enter(ctx, g, nil, func(w *work) (subnets []string) {
		for _, n := range w.nets {
			if (want.Spoofing || w.has().Spoofing) && n.subnet() != "" {
				subnets = append(subnets, n.Subnet)
			}
		}
		return subnets
	})
	defer done()
	if err != nil {
		return err
	}
	want, extra, err := w.aim(ctx, c, o)
	if err != nil {
		return err
	}
	q := w.ask(want, stops)
	if name := w.foreign(); name != "" {
		return conflict("LIST_IN_THE_WAY", inTheWay{name}.Error(), nil)
	}
	if o.Seen != q.Seen && (o.Seen != "" || len(q.Wakes) > 0) {
		a, err := w.told(c, q)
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
	case want.any() || w.featured():
		err = w.raise(ctx, want, q.Wakes, extra, true, free)
	case w.row != nil || w.marked():
		free()
		kept = w.keepsFirewall()
		err = w.lower(ctx)
	}
	if err != nil {
		return err
	}
	if _, err := c.Audit.Record(ctx, audit.Entry{Action: "walls.update", Category: "firewall", ResourceType: g.Kind, ResourceID: g.number(), ResourceName: marked.NameIn(g.Kind, w.Config),
		Details: map[string]any{"connectionId": g.Conn.ID, "node": g.Node, "spoofing": want.Spoofing, "extra": shown(g, w.claims),
			"outbound": map[string]any{"blocked": want.Blocked, "dns": want.DNS, "allowed": want.Allowed}, "changes": q.Changes, "wakes": q.Wakes}}); err != nil {
		return err
	}
	if w, err = d.open(ctx, w.g); err != nil {
		return err
	}
	if err := w.show(ctx); err != nil { // what is set may not be in effect yet
		return err
	}
	a, err := w.answer(c, w.ask(w.held(), nil))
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
// only changes lists and rules. free is called when nobody else has to wait any more.
func (w *work) raise(ctx context.Context, want settings, agreed []string, extra []claim, all bool, free func()) error {
	before := w.standing()
	if err := w.adopt(ctx, want, agreed); err != nil {
		return err
	}
	var err error
	if want.Spoofing {
		err = w.claimOwn(ctx, w.Config)
	} else {
		err = w.disown(ctx)
	}
	if err == nil && extra != nil {
		err = w.setExtras(ctx, extra)
	}
	if err == nil {
		err = w.makeWay(ctx)
	}
	if err != nil && extra != nil {
		// Without them the wall would cut off what a person wants to go on.
		return errors.Join(err, w.revert(context.WithoutCancel(ctx), before))
	}
	if free(); err == nil {
		err = w.forgetOwn(ctx, w.Config)
	}
	if err == nil {
		err = w.put(ctx, all)
	}
	return w.finish(ctx, err)
}

// lower takes the wall from a guest. The row stays until all of it is gone, so that
// the job finishes what was cut off.
func (w *work) lower(ctx context.Context) error {
	if err := w.adopt(ctx, settings{}, nil); err != nil {
		return err
	}
	if err := w.put(ctx, true); err != nil {
		return w.finish(ctx, err)
	}
	return w.forget(ctx)
}

// adopt stores how the wall of a guest is to be. What is stored of another guest that
// had the number goes.
func (w *work) adopt(ctx context.Context, want settings, agreed []string) error {
	identity := marked.Identity(w.Config)
	if w.row != nil && w.row.another(w.g.Kind, identity) {
		if err := w.replace(ctx); err != nil {
			return err
		}
	}
	before := switched{}
	if w.row != nil {
		before = w.row.Switched
	}
	if (w.row == nil || !w.row.made()) && len(before.Options) == 0 {
		before = w.guessed()
	}
	if _, err := w.k.DB.Exec(ctx, `INSERT INTO guest_walls (connection_id, vmid, kind, name, identity, spoofing, blocked, dns, allowed, switched, agreed, state, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, '`+waiting+`', $12, $12)
		ON CONFLICT (connection_id, vmid) DO UPDATE SET name = excluded.name, identity = coalesce(nullif(excluded.identity, ''), guest_walls.identity), spoofing = excluded.spoofing, blocked = excluded.blocked, dns = excluded.dns, allowed = excluded.allowed,
		switched = excluded.switched, agreed = excluded.agreed, state = excluded.state, problem = '', shown = NULL, gone_at = NULL, updated_at = excluded.updated_at`,
		w.g.Conn.ID, w.g.VMID, w.g.Kind, marked.NameIn(w.g.Kind, w.Config), identity, want.Spoofing, want.Blocked, want.DNS, append([]way{}, want.Allowed...), before, append([]string{}, agreed...), now()); err != nil {
		return fmt.Errorf("store the wall of a guest: %w", err)
	}
	return w.stored(ctx)
}

// guessed is what a wall had switched on at a guest that has one without our knowing,
// such as one from a backup. Without its lists the filter would leave it no address,
// so that goes with them.
func (w *work) guessed() switched {
	s := switched{Options: map[string]any{}}
	if slices.ContainsFunc(slices.Collect(maps.Values(w.Sets)), (*set).ours) {
		s.Options["ipfilter"] = nil
	}
	if _, _, is := w.isBlocked(); is {
		s.Options["policy_out"] = nil
	}
	return s
}

// standing is what is stored of the guest before a change, or nil when that is of
// another guest that had the number.
func (w *work) standing() *row {
	if w.row != nil && w.row.another(w.g.Kind, marked.Identity(w.Config)) {
		return nil
	}
	return w.row
}

// revert forgets what adopt has stored, before anything was changed.
func (w *work) revert(ctx context.Context, before *row) error {
	if before == nil {
		return w.forget(ctx)
	}
	if err := w.write(ctx, `spoofing = $4, blocked = $5, dns = $6, allowed = $7, agreed = $8, state = $9, problem = $10, switched = $11`,
		before.Spoofing, before.Blocked, before.DNS, before.Allowed, before.Agreed, before.State, before.Problem, before.Switched); err != nil {
		return err
	}
	if !before.Spoofing {
		return w.disown(ctx)
	}
	return w.stored(ctx)
}

// finish stores how it went. After a failure the job goes on.
func (w *work) finish(ctx context.Context, err error) error {
	if err != nil {
		return errors.Join(err, w.write(ctx, `problem = $4`, problem(err)))
	}
	return w.write(ctx, `state = '`+held+`', problem = '', shown = NULL, up_at = coalesce(up_at, $3)`)
}
