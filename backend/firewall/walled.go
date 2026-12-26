package firewall

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Package walls builds on this one, so what the routes here must know of a wall comes
// from its table. See docs/guest-walls.md.

// Wall is what a wall needs of the firewall of a guest.
type Wall struct {
	// Filters says that its cards are held to addresses, and Blocked that what goes
	// out is refused.
	Filters, Blocked bool
	// Switched are the options that the wall had switched on, with the value before.
	Switched map[string]any

	connection string
	vmid       int
}

// isWalled finds the guests that have a wall in guest_walls w, and not those that are
// just being made. filters is whether their cards are held.
const (
	filters  = `(w.spoofing OR EXISTS (SELECT 1 FROM guest_wall_addresses a WHERE a.connection_id = w.connection_id AND a.vmid = w.vmid AND a.who_kind NOT IN ('person', 'container')))`
	isWalled = `w.gone_at IS NULL AND (w.identity <> '' OR w.up_at IS NOT NULL) AND (w.blocked OR ` + filters + `)`
)

// Walled returns the wall of a guest, or nil when it has none.
func Walled(ctx context.Context, db authz.Querier, connection, kind, vmid string) (*Wall, error) {
	number, err := strconv.ParseInt(vmid, 10, 32)
	if err != nil {
		return nil, nil // no guest has such a number
	}
	w := &Wall{connection: connection, vmid: int(number)}
	err = db.QueryRow(ctx, `SELECT `+filters+`, w.blocked, coalesce(w.switched->'options', '{}') FROM guest_walls w WHERE w.connection_id = $1 AND w.kind = $2 AND w.vmid = $3 AND `+isWalled, connection, kind, w.vmid).Scan(&w.Filters, &w.Blocked, &w.Switched)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look for the wall of a guest: %w", err)
	}
	return w, nil
}

// AllWalled returns the guests of a cluster that have a wall, such as "qemu/100".
func AllWalled(ctx context.Context, db authz.Querier, connection string) (map[string]bool, error) {
	rows, err := db.Query(ctx, `SELECT w.kind || '/' || w.vmid FROM guest_walls w WHERE w.connection_id = $1 AND `+isWalled, connection)
	if err != nil {
		return nil, fmt.Errorf("look for the walls of a cluster: %w", err)
	}
	keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("look for the walls of a cluster: %w", err)
	}
	out := map[string]bool{}
	for _, key := range keys {
		out[key] = true
	}
	return out, nil
}

const needsIt = "This guest has a wall, and that needs %s. Change it on the page “Walls” of the guest"

func isTrue(text string) bool {
	return slices.Contains([]string{"1", "on", "yes", "true"}, strings.ToLower(text))
}

// keeps says why some options cannot be set, or "".
func (w *Wall) keeps(options map[string]string) string {
	if w == nil {
		return ""
	}
	off := func(option string) bool { v, given := options[option]; return given && !isTrue(v) }
	out, sent := options["policy_out"]
	switch {
	case off("enable"):
		return fmt.Sprintf(needsIt, "its firewall")
	case w.Filters && (off("ipfilter") || off("macfilter")):
		return fmt.Sprintf(needsIt, "the filters for addresses")
	case w.Blocked && sent && out != "DROP":
		return fmt.Sprintf(needsIt, "the policy for what goes out, because outbound traffic is blocked")
	}
	return ""
}

func walledRefusal(text string) error {
	return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": text, "code": "WALLED"}}
}

// theirs returns what else has to be set when somebody sets options. Who switches the
// firewall on expects that it refuses what no rule lets in. The policy that lets all
// in may be there only because the wall had switched the firewall on.
func (w *Wall) theirs(options map[string]string, now object) proxmox.Form {
	if w == nil || !isTrue(options["enable"]) || options["policy_in"] != "" || now["policy_in"] != "ACCEPT" {
		return nil
	}
	switch before, ours := w.Switched["policy_in"]; {
	case !ours:
		return nil
	case before == nil:
		return proxmox.Form{{"delete", "policy_in"}}
	default:
		return proxmox.Form{{"policy_in", loose.Text(before)}}
	}
}

// handOver remembers that somebody decided about options that the wall had switched
// on. From then on they stay when the wall goes.
func (w *Wall) handOver(ctx context.Context, db *pgxpool.Pool, options map[string]string) error {
	if w == nil {
		return nil
	}
	left := maps.Clone(w.Switched)
	if _, set := options["policy_in"]; set || isTrue(options["enable"]) {
		delete(left, "policy_in")
	}
	if isTrue(options["enable"]) {
		delete(left, "enable")
	}
	if len(left) == len(w.Switched) {
		return nil
	}
	if _, err := db.Exec(ctx, `UPDATE guest_walls SET switched = jsonb_set(switched, '{options}', $3) WHERE connection_id = $1 AND vmid = $2`, w.connection, w.vmid, left); err != nil {
		return fmt.Errorf("store who switched the firewall of a guest on: %w", err)
	}
	return nil
}

func (r *request) wall() (*Wall, error) {
	return Walled(r.Context(), r.DB, r.conn.ID, r.Param("vmType"), r.Param("vmid"))
}

// setGuestOptions is setOptions for a guest, which may have a wall.
func setGuestOptions(r *request) error {
	in, err := r.body()
	if err != nil {
		return err
	}
	return r.writeOptions(optionsForm(in), "")
}

// writeOptions changes options of a guest. digest is that of the options the change was
// made for, or "" for whatever they are now.
func (r *request) writeOptions(form proxmox.Form, digest string) error {
	w, err := r.wall()
	if err != nil {
		return err
	}
	options := map[string]string{}
	for _, f := range form {
		options[f[0]] = f[1]
	}
	if why := w.keeps(options); why != "" {
		return walledRefusal(why)
	}
	path := guestPath(r) + "/options"
	if w != nil && isTrue(options["enable"]) {
		now, err := proxmox.Get[object](r.Context(), r.Proxmox, r.conn, path)
		if err != nil {
			return err
		}
		if more := w.theirs(options, now); more != nil {
			form, digest = append(form, more...), cmp.Or(digest, field(now, "digest"))
		}
	}
	_, err = r.Proxmox.PVE(r.Context(), r.conn, proxmox.Request{Method: "PUT", Path: path, Body: withDigest(form, digest)})
	if err == nil || proxmox.MaybeDone(err) {
		err = errors.Join(err, w.handOver(context.WithoutCancel(r.Context()), r.DB, options))
	}
	if err != nil {
		return err
	}
	return r.JSON(http.StatusOK, updated)
}
