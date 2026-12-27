package balancers

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/database"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

const changeRun = "balancer-change"

const stepClear = "clear"

var changeSteps = []k8sruns.Step{{Key: stepConfigure, Title: "Configuration"}, {Key: stepClear, Title: "Clean up"}}

func addChanging(k *api.Kit) {
	k8sruns.Of(k).Add(changeRun, k8sruns.Kind{Do: changeMachines, Resumes: true, Row: rowOf("update")})
}

func changeMachines(r *k8sruns.Run, step string) error {
	w, ctx, done, err := workOf(r)
	if err != nil {
		return err
	}
	defer done()
	p, err := w.wanted(ctx)
	if err != nil {
		return err
	}
	if step == stepClear {
		return w.clear(ctx, &p)
	}
	late, err := w.bring(ctx, &p, true)
	w.Seen = w.look(ctx)
	if err = errors.Join(err, w.record(ctx)); err == nil && len(late) > 0 {
		err = errors.New("Not every machine has it: " + strings.Join(late, "; "))
	}
	return err
}

// bring gives each machine what it is to run: first the one without the public address. A
// machine that does not answer is left for later, and said in late. When one refuses it,
// the other keeps what it has. Asked for by a person, it is also given to a machine that
// refused it before, or that runs something else than it was given.
func (w *work) bring(ctx context.Context, p *plan, byPerson bool) (late []string, err error) {
	w.Seen = w.look(ctx)
	order := w.whole()
	holds := func(m *machine) int {
		if w.Seen.Machines[m.Corner].Holds {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(order, func(a, b *machine) int { return cmp.Compare(holds(a), holds(b)) })
	for _, m := range order {
		g := w.Seen.Machines[m.Corner]
		switch {
		case m.Has == p.mark && (g.Runs == m.Runs || !byPerson):
			continue
		case m.Refused == p.mark && !byPerson:
			return late, nil // and the other one is not to have it either
		case g.How != serves && g.How != broken:
			late = append(late, fmt.Sprintf("%d is %s", m.VMID, g))
			continue
		}
		// New ports are open before HAProxy listens there, and old ones stay until then.
		both := slices.DeleteFunc(union(m.Ports, portsOf(w.Listeners)), func(p int) bool { return p == unsure })
		if !slices.Equal(m.Ports, both) {
			if err := w.plug(ctx, m, both); err != nil {
				late = append(late, fmt.Sprintf("the ports of %d: %s", m.VMID, err))
				continue
			}
		}
		err := w.give(ctx, m, p)
		if errors.Is(err, errRefused) || errors.Is(err, errKept) {
			return late, err
		}
		if err != nil {
			late = append(late, err.Error())
			continue
		}
		w.gave = true
	}
	return late, ctx.Err()
}

// clear closes the ports and deletes the certificates that no listener needs any more, at
// the machines that have the plan.
func (w *work) clear(ctx context.Context, p *plan) (err error) {
	ports := portsOf(w.Listeners)
	for i := range w.machines {
		m := &w.machines[i]
		if m.Has != p.mark {
			continue
		}
		if !slices.Equal(m.Ports, ports) {
			if failed := w.plug(ctx, m, ports); failed != nil {
				err = errors.Join(err, fmt.Errorf("The ports of the machine %d: %w", m.VMID, failed))
			}
		}
		if extra(w.Seen.Machines[m.Corner].files, p.sums()) || w.run != nil {
			b, _ := w.box(m)
			if failed := b.tidy(ctx, p.sums()...); failed != nil {
				err = errors.Join(err, fmt.Errorf("The certificates of the machine %d: %w", m.VMID, failed))
			}
		}
	}
	return err
}

// extra reports whether something is there that nobody needs.
func extra(there, need []string) bool {
	return slices.ContainsFunc(there, func(one string) bool { return !slices.Contains(need, one) })
}

// changeBalancer stores what a tenant wants now. New listeners go to the machines as a run.
// A new name or note is no work for them.
func changeBalancer(c *api.Call, home vdc.Place) error {
	var in struct {
		Version   int     `json:"version"`
		Name      *string `json:"name"`
		Note      *string `json:"note"`
		Listeners []port  `json:"listeners"`
	}
	if err := c.DecodeStrict(&in); err != nil {
		return err
	}
	ctx := c.Context()
	if err := awake(ctx, c.DB, home.Connection); err != nil {
		return err
	}
	b, err := balancerIn(ctx, c.DB, home.ID, c.Param("balancer"), "")
	if err != nil {
		return err
	}
	// What is left out stays as it is, so nobody closes a port by forgetting it.
	name, note := b.Name, b.Note
	if in.Name != nil {
		name = strings.TrimSpace(*in.Name)
	}
	if in.Note != nil {
		note = strings.TrimSpace(*in.Note)
	}
	if err := called(name, note); err != nil {
		return err
	}
	if err := b.takes(in.Version); err != nil {
		return err
	}
	listeners := b.Listeners
	if in.Listeners != nil {
		f, err := fieldOf(ctx, c.Kit, home.ID, b.Network)
		if err != nil {
			return err
		}
		if listeners, err = wished(c, f, b.Listeners, in.Listeners); err != nil {
			return err
		}
	}
	same, err := alike(b.Listeners, listeners)
	if err != nil {
		return err
	}
	run := b.Run
	if !same {
		run = ids.UUID()
	}
	store := func(tx pgx.Tx) error {
		if err := certified(ctx, tx, home.ID, listeners); err != nil {
			return err
		}
		now, err := balancerIn(ctx, tx, home.ID, b.ID, " FOR UPDATE")
		if err != nil {
			return err
		}
		if err := now.takes(in.Version); err != nil {
			return err
		}
		return b.keep(c, tx, home, name, note, listeners, run)
	}
	if same {
		err = c.Tx(store)
	} else {
		err = startChange(c, home, run, b.ID, name, store)
	}
	if err != nil {
		return err
	}
	return answer(c, http.StatusAccepted, home, b.ID)
}

// startChange starts the run that brings a change to the machines. store is part of its
// transaction.
func startChange(c *api.Call, home vdc.Place, run, balancer, name string, store func(pgx.Tx) error) error {
	_, err := k8sruns.Of(c.Kit).Start(c, k8sruns.New{ID: run, Kind: changeRun, Title: "Change the balancer", Target: name, Tenant: home.Tenant, Lock: lockOf(balancer), Plan: balancer, Steps: changeSteps}, store)
	if errors.Is(err, k8sruns.ErrBusy) {
		return errWorks
	}
	return err
}

// awake refuses while balancers rest on a cluster after an import.
func awake(ctx context.Context, db authz.Querier, connection string) error {
	p, _, err := platformOf(ctx, db, connection)
	if err == nil && p.Paused {
		err = p.offers(nil)
	}
	return err
}

// stands refuses work on a balancer that is not there yet, or not for long.
func (b *balancer) stands() error {
	switch {
	case b.DeletingAt != nil:
		return refuse(http.StatusConflict, "DELETING", "This load balancer is being deleted")
	case b.ServedAt == nil:
		return refuse(http.StatusConflict, "NOT_MADE", "This load balancer never served. Let its making go on first, or delete it.")
	}
	return nil
}

// takes also refuses a change of a balancer that is another one since somebody looked.
func (b *balancer) takes(version int) error {
	err := b.stands()
	if err == nil && version != b.Version {
		err = refuse(http.StatusConflict, "CHANGED", "Somebody has changed this load balancer since you looked. Look at it again.")
	}
	return err
}

func alike(a, b []listener) (bool, error) {
	before, err := json.Marshal(a)
	if err != nil {
		return false, err
	}
	after, err := json.Marshal(b)
	return string(before) == string(after), err
}

const lateText = "The last change is not in yet. The one before it serves."

// keep stores a change. Until somebody has looked again, new listeners are not in.
func (b *balancer) keep(c *api.Call, tx pgx.Tx, home vdc.Place, name, note string, listeners []listener, run string) error {
	ctx := c.Context()
	set, args := `name = $2, note = $3, version = version + 1, updated_at = $4`, []any{b.ID, name, note, now()}
	details := object{"vdcId": home.ID, "vdc": home.Name, "version": b.Version + 1}
	if name != b.Name {
		details["before"] = b.Name
	}
	if run != b.Run {
		set += `, listeners = $5, changed = version + 1, wanted = '', state = $6, problem = $7, run_id = $8`
		args = append(args, listeners, waiting, lateText, run)
		details["listeners"], details["listenersBefore"] = summary(listeners), summary(b.Listeners)
	}
	if _, err := tx.Exec(ctx, `UPDATE balancers SET `+set+` WHERE id = $1`, args...); database.Duplicate(err) {
		return errNameTaken
	} else if err != nil {
		return fmt.Errorf("store a change of a balancer: %w", err)
	}
	if name != b.Name {
		if _, err := tx.Exec(ctx, `UPDATE vdc_ipam_allocations SET hostname = $3 WHERE vmid IS NULL AND mac = ANY($2) AND vdc_id = $1`, b.VDC, []string{b.Corners[0].MAC, b.Corners[1].MAC}, label(name)); err != nil {
			return fmt.Errorf("store the name of a balancer beside its addresses: %w", err)
		}
	}
	return told(c, tx, home, audit.Entry{Action: "update", ResourceType: "balancer", ResourceID: b.ID, ResourceName: name, Details: details})
}

// fresh is how old an answer about the targets may be.
const fresh = 10 * time.Second

// looks reports whether the caller is the one who asks the machines now. When many come at
// once, one does, and the others get what is stored.
func (b *balancer) looks(ctx context.Context, db *pgxpool.Pool) (bool, error) {
	at := now()
	tag, err := db.Exec(ctx, `UPDATE balancers SET asked_at = $2 WHERE id = $1 AND served_at IS NOT NULL AND (checked_at IS NULL OR checked_at < $3) AND (asked_at IS NULL OR asked_at < $3)`, b.ID, at, at.Add(-fresh))
	if err != nil {
		return false, fmt.Errorf("store that somebody looks at a balancer: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// showHealth asks the machines how they and the targets are, unless somebody did so just
// now.
func showHealth(c *api.Call, home vdc.Place) error {
	ctx := c.Context()
	b, err := balancerIn(ctx, c.DB, home.ID, c.Param("balancer"), "")
	if err != nil {
		return err
	}
	looks, err := b.looks(ctx, c.DB)
	if err != nil {
		return err
	}
	if looks {
		w, err := openWork(ctx, c.Kit, b)
		if err != nil {
			return err
		}
		w.Seen = w.look(ctx)
		if err := w.record(ctx); err != nil {
			return err
		}
		b = w.balancer
	}
	all, err := show(ctx, c.Kit, []balancer{b}, home.Connection, nil)
	if err != nil {
		return err
	}
	s := all[0]
	listeners := []object{}
	for _, l := range s.Listeners {
		targets := []object{}
		for _, t := range l.Targets {
			targets = append(targets, object{"id": strconv.Itoa(t.ID), "state": t.State, "why": t.Why})
		}
		listeners = append(listeners, object{"id": l.ID, "port": l.Port, "targets": targets})
	}
	return c.JSON(http.StatusOK, data{object{"state": s.State, "problem": s.Problem, "serving": s.Serving, "checkedAt": s.CheckedAt, "listeners": listeners}})
}
