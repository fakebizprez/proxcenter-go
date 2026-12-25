package zones

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// settling is how long a change with a lost answer may still go on in Proxmox
// before its result is looked at. Tests make it shorter.
var settling = 3 * time.Second

const maxChanges = 5000 // of one step

// change makes one change after another until next has none. It looks again
// after each, and never sends one again that did nothing.
func (e *engine) change(ctx context.Context, conn proxmox.Connection, next func(context.Context) (*write, error)) error {
	last, clashes := "", 0
	var lost error
	for range maxChanges {
		w, err := next(ctx)
		if err != nil {
			return err
		}
		if w == nil {
			return nil
		}
		if w.key() == last {
			if lost != nil {
				return fmt.Errorf("Proxmox gave no answer to a change, and has not done it: %w", lost)
			}
			return errors.New("Proxmox said yes to a change, and has not done it")
		}
		q := proxmox.Request{Method: w.method, Path: w.path}
		if w.form != nil {
			q.Body = w.form
		}
		_, err = e.kit.Proxmox.PVE(ctx, conn, q)
		last, lost = w.key(), nil
		switch {
		case err == nil:
			clashes = 0
		case proxmox.MaybeDone(err):
			lost = err
			select {
			case <-time.After(settling):
			case <-ctx.Done():
				return ctx.Err()
			}
		case isClash(err) && clashes < 5:
			// Somebody else changed the list. Look at it as it is now.
			clashes++
			last = ""
		default:
			return err
		}
	}
	return errors.New("this step does not come to an end")
}

// said is what Proxmox says about a failure, without the call and the JSON.
func said(err error) string {
	text := strings.TrimSpace(err.Error())
	var e *proxmox.StatusError
	if i := strings.Index(text, "{"); i >= 0 && errors.As(err, &e) {
		var body struct {
			Message string            `json:"message"`
			Errors  map[string]string `json:"errors"`
		}
		if json.Unmarshal([]byte(text[i:]), &body) == nil {
			out := []string{strings.TrimSpace(body.Message)}
			for _, field := range slices.Sorted(maps.Keys(body.Errors)) {
				out = append(out, field+": "+strings.TrimSpace(body.Errors[field]))
			}
			if words := strings.TrimSpace(strings.Join(out, " ")); words != "" {
				return "Proxmox says: " + words
			}
		}
	}
	return text
}

func isClash(err error) bool {
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "detected modified configuration") || strings.Contains(text, "file changed by other user")
}

func (e *engine) do(ctx context.Context, id string, s *step) error {
	conn, err := open(ctx, e.kit, id)
	if err != nil {
		return err
	}
	defer e.hold(id)()
	switch t := s.target; s.Kind {
	case stepSet:
		return e.fillSet(ctx, conn, t)
	case stepTrim:
		return e.trimSet(ctx, conn, t)
	case stepGroup:
		return e.change(ctx, conn, func(ctx context.Context) (*write, error) {
			n, err := readNamed(ctx, e.kit, conn, groupsPath, "group", t.Tag)
			if err != nil {
				return nil, err
			}
			return extend(n, t.Tag, t.Comment, t.Rules)
		})
	case stepPrune:
		return e.change(ctx, conn, func(ctx context.Context) (*write, error) {
			n, err := readNamed(ctx, e.kit, conn, groupsPath, "group", t.Tag)
			return prune(n, t.Rules), err
		})
	case stepAttach, stepLast, stepFree:
		g, err := find(ctx, e.kit, conn, t.Kind, t.VMID)
		if err != nil {
			return err
		}
		if g == nil {
			s.Note = "The guest does not exist any more, so there was nothing to do."
			return e.store(ctx, `UPDATE zone_guests SET switched = NULL, gone = true WHERE connection_id = $1 AND vmid = $2`, conn.ID, t.VMID)
		}
		defer firewall.Changed(e.kit, conn, g.Kind, g.number())
		if s.Kind == stepFree {
			return e.freeGuest(ctx, conn, t, g)
		}
		return e.placeRules(ctx, conn, s.Kind, t, g)
	case stepDrop:
		return e.dropAll(ctx, conn, t)
	}
	return fmt.Errorf("nobody knows the step %s", s.Kind)
}

func (e *engine) store(ctx context.Context, sql string, args ...any) error {
	if _, err := e.kit.DB.Exec(ctx, sql, args...); err != nil {
		return fmt.Errorf("store what is done: %w", err)
	}
	return nil
}

func (e *engine) fillSet(ctx context.Context, conn proxmox.Connection, t target) error {
	// Written down first: from now on the set may hold them.
	if err := e.store(ctx, `UPDATE zone_guests SET sets = array_remove(sets, $3) || $3::text, applied_typed = typed WHERE connection_id = $1 AND vmid = ANY($2)`, conn.ID, append([]int{}, t.Members...), t.Tag); err != nil {
		return err
	}
	return e.change(ctx, conn, func(ctx context.Context) (*write, error) {
		n, err := readNamed(ctx, e.kit, conn, setsPath, "name", t.Tag)
		if err != nil {
			return nil, err
		}
		return fill(n, t.Tag, t.Comment, t.Addresses)
	})
}

func (e *engine) trimSet(ctx context.Context, conn proxmox.Connection, t target) error {
	if err := e.change(ctx, conn, func(ctx context.Context) (*write, error) {
		n, err := readNamed(ctx, e.kit, conn, setsPath, "name", t.Tag)
		return trim(n, t.Addresses), err
	}); err != nil {
		return err
	}
	return e.store(ctx, `UPDATE zone_guests SET sets = array_remove(sets, $3) WHERE connection_id = $1 AND NOT vmid = ANY($2)`, conn.ID, append([]int{}, t.Members...), t.Tag)
}

// placeRules puts the group or the last rule at a guest.
func (e *engine) placeRules(ctx context.Context, conn proxmox.Connection, kind string, t target, g *guest) error {
	known, err := e.recorded(ctx, conn.ID, t.VMID)
	if err != nil {
		return err
	}
	after := known.and(switchedIn(g.Rules)).and(t.Switch)
	if !g.filtered() && t.Switch == nil {
		return fmt.Errorf("the firewall of %s was switched off since. Look at the changes again", g.called())
	}
	if action := lastAction(t.Mode, *g, after); action != t.Action {
		return fmt.Errorf("the firewall of %s was changed since. Look at the changes again", g.called())
	}
	at := t.place(g, after)
	next := at.finish
	if kind == stepAttach {
		next = at.attach
	}
	if err := e.changeRules(ctx, conn, g, next); err != nil {
		return err
	}
	if kind == stepAttach || t.Switch == nil {
		return nil
	}
	// Its rules are complete, so now it may be filtered. What is switched on is
	// written down before.
	if err := e.store(ctx, `UPDATE zone_guests SET switched = $3 WHERE connection_id = $1 AND vmid = $2`, conn.ID, t.VMID, after); err != nil {
		return err
	}
	if t.Switch.Options {
		if err := e.setOptions(ctx, conn, g, true); err != nil {
			return err
		}
	}
	return e.setCards(ctx, conn, g, t.Switch.Cards, true)
}

func (e *engine) changeRules(ctx context.Context, conn proxmox.Connection, g *guest, next func([]line) *write) error {
	return e.change(ctx, conn, func(ctx context.Context) (*write, error) {
		rules, err := rulesOf(ctx, e.kit, conn, g.wall()+"/rules")
		if err != nil {
			return nil, err
		}
		g.Rules = rules
		return next(rules), nil
	})
}

func (e *engine) recorded(ctx context.Context, connection string, vmid int) (*switched, error) {
	b, err := read(ctx, e.kit.DB, connection)
	if err != nil {
		return nil, err
	}
	for _, m := range b.guests {
		if m.VMID == vmid && !m.Gone {
			return m.Switched, nil
		}
	}
	return nil, nil
}

func (e *engine) setOptions(ctx context.Context, conn proxmox.Connection, g *guest, on bool) error {
	return e.change(ctx, conn, func(ctx context.Context) (*write, error) {
		options, err := proxmox.Get[object](ctx, e.kit.Proxmox, conn, g.wall()+"/options")
		if err != nil || firewall.IsOn(options) == on {
			return nil, err
		}
		digest, _ := options["digest"].(string)
		return &write{"PUT", g.wall() + "/options", withDigest(proxmox.Form{{"enable", map[bool]string{true: "1", false: "0"}[on]}}, digest)}, nil
	})
}

// setCards switches the firewall of some network cards. A card that is gone or
// new is left alone.
func (e *engine) setCards(ctx context.Context, conn proxmox.Connection, g *guest, cards []string, on bool) error {
	if len(cards) == 0 {
		return nil
	}
	defer firewall.CardsChanged(e.kit, conn, g.Kind, g.number(), on, false)
	return e.change(ctx, conn, func(ctx context.Context) (*write, error) {
		config, err := proxmox.Get[object](ctx, e.kit.Proxmox, conn, g.config())
		if err != nil {
			return nil, err
		}
		form := proxmox.Form{}
		for _, card := range cards {
			if text, ok := config[card].(string); ok && firewall.HasFilter(text) != on {
				form.Add(card, firewall.WithFilter(text, on))
			}
		}
		if len(form) == 0 {
			return nil, nil
		}
		digest, _ := config["digest"].(string)
		return &write{"PUT", g.config(), withDigest(form, digest)}, nil
	})
}

// freeGuest takes everything of ours from a guest. What was switched on goes off
// first, because the policy of the guest would refuse everything without our
// rules.
func (e *engine) freeGuest(ctx context.Context, conn proxmox.Connection, t target, g *guest) error {
	known, err := e.recorded(ctx, conn.ID, t.VMID)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(g.Rules, func(l line) bool { return l.of(t.Tags, t.All) }) {
		known = known.and(switchedIn(g.Rules))
	}
	if known != nil {
		// A later step of this may run without the comment that says it.
		if err := e.store(ctx, `UPDATE zone_guests SET switched = $3 WHERE connection_id = $1 AND vmid = $2`, conn.ID, t.VMID, known); err != nil {
			return err
		}
		if known.Options {
			if err := e.setOptions(ctx, conn, g, false); err != nil {
				return err
			}
		}
		if err := e.setCards(ctx, conn, g, known.Cards, false); err != nil {
			return err
		}
	}
	if err := e.changeRules(ctx, conn, g, func(rules []line) *write { return free(g.wall(), rules, t.Tags, t.All) }); err != nil {
		return err
	}
	return e.store(ctx, `UPDATE zone_guests SET switched = NULL WHERE connection_id = $1 AND vmid = $2`, conn.ID, t.VMID)
}

// dropAll deletes groups and sets that nobody needs. A guest may have got the
// rules since the plan was made, and would refuse everything without its group.
func (e *engine) dropAll(ctx context.Context, conn proxmox.Connection, t target) error {
	c := cluster{}
	var err error
	if c.guests, err = listGuests(ctx, e.kit, conn); err != nil {
		return err
	}
	each(sorted(c.guests), func(vmid int) {
		if g := c.guests[vmid]; !g.Away {
			if rules, err := rulesOf(ctx, e.kit, conn, g.wall()+"/rules"); err == nil {
				g.Rules, g.Read = rules, true
			}
		}
	})
	if unread := c.unread(); len(unread) > 0 {
		return fmt.Errorf("these guests could not be read, and may still use a group: %s", strings.Join(unread, ", "))
	}
	for _, vmid := range sorted(c.guests) {
		if g := c.guests[vmid]; slices.ContainsFunc(g.Rules, func(l line) bool { return l.Type == "group" && slices.Contains(t.Groups, l.Action) }) {
			return fmt.Errorf("%s uses a group that would be deleted. Close this run, and look at the changes again", g.called())
		}
	}
	for _, k := range []struct {
		names     []string
		path, key string
	}{{t.Groups, groupsPath, "group"}, {t.Sets, setsPath, "name"}} {
		for _, name := range k.names {
			err := e.change(ctx, conn, func(ctx context.Context) (*write, error) {
				n, err := readNamed(ctx, e.kit, conn, k.path, k.key, name)
				if err != nil {
					return nil, err
				}
				w, err := drop(n, k.path)
				if errors.Is(err, errHeld) {
					return nil, nil
				}
				return w, err
			})
			if err != nil {
				return err
			}
			if err := e.store(ctx, `UPDATE zone_guests SET sets = array_remove(sets, $2) WHERE connection_id = $1`, conn.ID, name); err != nil {
				return err
			}
		}
	}
	return nil
}
