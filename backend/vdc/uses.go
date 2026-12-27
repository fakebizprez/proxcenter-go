package vdc

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// holdable is what can still be needed when somebody wants to delete it or give it
// back, with the words for it.
var holdable = map[string]string{"vdc": "virtual datacenter", "network": "network", "address": "address"}

type holder struct{ of, kind, sql string }

var holders []holder

// Holds adds a kind of thing that keeps a vDC, a network or an address from going.
// The query takes the id of a row of vdcs, vdc_vnets or public_ips as $1, and
// returns the name of each thing that still needs it.
//
// Call it from an init function in a file of its own in this package, such as
// uses_balancers.go. Then whoever deletes a vDC knows every kind, also in a test,
// and this package imports no feature. Store such a thing in a transaction that
// locks the vDC, the network or the address it needs, as a foreign key does or
// SELECT … FOR KEY SHARE. Then a deletion waits for it and finds it.
//
// Whoever needs vdcnet.Alone as well takes that first, then begins the transaction,
// and locks the vDC before its networks and addresses, as the deletions do. Never call
// Alone inside a transaction. A deletion in Alone would wait for that transaction, and
// the transaction for Alone, for ever: PostgreSQL does not see the mutex in Alone.
func Holds(of, kind, sql string) {
	if holdable[of] == "" || kind == "" || slices.ContainsFunc(holders, func(h holder) bool { return h.of == of && h.kind == kind }) {
		panic(fmt.Sprintf("vdc: bad kind %q of what holds a %q", kind, of))
	}
	holders = append(holders, holder{of, kind, sql})
}

// Uses returns the names of what still needs a “vdc”, a “network” or an “address”,
// by kind. Who needs a network needs its vDC too, because the network goes with it. A
// lookup that fails is an error, so that something in use is never taken for free.
func Uses(ctx context.Context, db authz.Querier, of, id string) (map[string][]string, error) {
	if holdable[of] == "" {
		return nil, fmt.Errorf("vdc: nobody knows what uses a %q", of)
	}
	list := func(sql, id string) ([]string, error) {
		rows, err := db.Query(ctx, sql, id)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, pgx.RowTo[string])
	}
	things := map[string][]string{of: {id}}
	if of == "vdc" {
		networks, err := list(`SELECT id FROM vdc_vnets WHERE vdc_id = $1 ORDER BY id`, id)
		if err != nil {
			return nil, fmt.Errorf("look up the networks of a vDC: %w", err)
		}
		things["network"] = networks
	}
	out := map[string][]string{}
	for _, h := range holders {
		for _, thing := range things[h.of] {
			names, err := list(h.sql, thing)
			if err != nil {
				return nil, fmt.Errorf("look up the %s of a %s: %w", h.kind, h.of, err)
			}
			for _, name := range names {
				if !slices.Contains(out[h.kind], name) {
					out[h.kind] = append(out[h.kind], name)
				}
			}
		}
	}
	return out, nil
}

// Free refuses with 409 while something still needs a vDC, a network or an address,
// and names it.
func Free(ctx context.Context, db authz.Querier, of, id string) error {
	used, err := Uses(ctx, db, of, id)
	if err != nil || len(used) == 0 {
		return err
	}
	var names []string
	for _, kind := range slices.Sorted(maps.Keys(used)) {
		names = append(names, used[kind]...)
	}
	return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{
		"error": "This " + holdable[of] + " is still in use by " + Shortened(names) + ". Remove that first.", "code": "IN_USE", "uses": used}}
}

// Shortened lists names for people: the first five, and how many more there are.
func Shortened(names []string) string {
	const most = 5
	if more := len(names) - most; more > 0 {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:most], ", "), more)
	}
	return strings.Join(names, ", ")
}
