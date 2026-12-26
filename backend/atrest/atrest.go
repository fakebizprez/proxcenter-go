// Package atrest keeps the server from changing clusters by itself while its database may
// be older than they are, or a second one beside the real one. Then everything that works
// by itself rests until the provider has looked.
//
// The idea: a copy of a database cannot tell by its rows that it is one, but PostgreSQL
// gives each table a number, and another one when a copy is played back. So the server
// writes down the number of one, with those of the database and of PostgreSQL itself. A copy of the files of PostgreSQL keeps them, and
// for that there is a setting. See docs/standby.md.
package atrest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/audit"
)

// Setting lets everything rest at a start, for a copy that nothing else gives away.
const Setting = "PROXCENTER_AT_REST"

// Plans stops what starts work by itself: restored jobs from making full copies or deleting
// anything, restored pools from giving out addresses, and restored DNS servers from being
// written to. Each statement is for a table.
var Plans = map[string]string{
	"replication_plans": `UPDATE replication_plans SET enabled = false, leaving = false, next_at = NULL`,
	// A copy that this database does not know counts as none.
	"replication_guests": `UPDATE replication_guests g SET state = CASE WHEN state = 'leaving' THEN 'copying' ELSE state END, copy_id = (SELECT id FROM replication_runs r WHERE r.id = g.copy_id)`,
	"drill_plans":        `UPDATE drill_plans SET enabled = false, next_at = NULL`,
	// Addresses may have been given out since. The next look at the clusters finds them.
	"public_ip_pools": `UPDATE public_ip_pools SET looked_at = NULL`,
	"dns_servers":     `UPDATE dns_servers SET paused = true`,
}

const (
	// Walls keeps the walls of guests as they are in Proxmox until a person has seen what
	// would change. See docs/guest-walls.md.
	Walls = `UPDATE guest_walls SET state = 'paused', shown = NULL`
	// Balancers keeps the machines of balancers as they are until the provider has compared
	// them with the rows. See docs/load-balancers.md.
	Balancers = `UPDATE balancer_platforms SET paused = true`
)

// Start looks which database this is, before anything works with it, and lets everything
// rest when it is a copy or the setting says so.
func Start(ctx context.Context, db *pgxpool.Pool, log *slog.Logger, getenv func(string) string) error {
	why := ""
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		var here, known string
		if err := tx.QueryRow(ctx, `SELECT concat_ws('/', c.system_identifier, d.oid, 'database_home'::regclass::oid) FROM pg_control_system() c, pg_database d WHERE d.datname = current_database()`).Scan(&here); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT home FROM database_home`).Scan(&known)
		switch {
		case errors.Is(err, pgx.ErrNoRows): // the first start with this table
		case err != nil:
			return err
		case known != here:
			why = "The database is a copy that was played back"
		}
		if strings.EqualFold(strings.TrimSpace(getenv(Setting)), "true") {
			why = Setting + " is set"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO database_home (home) VALUES ($1) ON CONFLICT ("only") DO UPDATE SET home = excluded.home`, here); err != nil || why == "" {
			return err
		}
		for _, sql := range Plans {
			if _, err := tx.Exec(ctx, sql); err != nil {
				return err
			}
		}
		for _, sql := range []string{Walls, Balancers} {
			if _, err := tx.Exec(ctx, sql); err != nil {
				return err
			}
		}
		_, err = audit.RecordTx(ctx, tx, audit.Entry{Action: "rest", Category: "settings", ResourceType: "configuration", Details: map[string]any{"why": why}})
		return err
	})
	if err != nil {
		return fmt.Errorf("find out whether the database is a copy: %w", err)
	}
	if why != "" {
		log.Warn("walls, load balancers, DNS servers, replication and drills rest until the provider has looked, see docs/install.md", "why", why)
	}
	return nil
}
