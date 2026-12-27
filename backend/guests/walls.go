package guests

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Package walls builds on this one, so what a deletion and a move do to the rows of
// a wall is here. See docs/guest-walls.md.

// execer is the pool or a transaction.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// wallGoes says that a guest is being deleted. Its wall goes once the number is
// free. When the deletion fails the wall stays, so nobody sheds it that way.
func wallGoes(ctx context.Context, db execer, connection, vmid string) error {
	number, err := strconv.ParseInt(vmid, 10, 32)
	if err != nil {
		return nil // no guest has such a number
	}
	_, err = db.Exec(ctx, `UPDATE guest_walls SET gone_at = $3 WHERE connection_id = $1 AND vmid = $2`, connection, number, time.Now().UTC())
	return err
}

// MoveWall takes the wall of a guest along when it has gone to another cluster or
// virtual datacenter. vdc is where it is now, "" for none. Its own addresses are
// worked out anew there, and extra ones only stay when their network is there too.
// stays says that the source is still there: then both have one.
func MoveWall(ctx context.Context, db execer, from, vmid, to, landed, vdc string, stays bool) error {
	do := func(sql string, args ...any) error {
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			return fmt.Errorf("take the wall of a guest along: %w", err)
		}
		return nil
	}
	const source = `EXISTS (SELECT 1 FROM guest_walls WHERE connection_id = $1 AND vmid = $2::int)`
	if err := do(`DELETE FROM guest_walls WHERE connection_id = $3 AND vmid = $4::int AND NOT (connection_id = $1 AND vmid = $2::int) AND `+source, from, vmid, to, landed); err != nil {
		return err
	}
	if stays {
		return do(`INSERT INTO guest_walls (connection_id, vmid, kind, name, identity, spoofing, blocked, dns, allowed, switched, agreed, state, created_at, updated_at)
			SELECT $3, $4::int, kind, name, identity, spoofing, blocked, dns, allowed, switched, agreed, CASE WHEN state = 'held' THEN 'waiting' ELSE state END, $5, $5 FROM guest_walls WHERE connection_id = $1 AND vmid = $2::int`, from, vmid, to, landed, time.Now().UTC())
	}
	if err := do(`UPDATE guest_walls SET connection_id = $3, vmid = $4::int, state = CASE WHEN state = 'held' THEN 'waiting' ELSE state END, lists = '{}', servers = '[]', shown = NULL, up_at = NULL, gone_at = NULL, updated_at = $5 WHERE connection_id = $1 AND vmid = $2::int`, from, vmid, to, landed, time.Now().UTC()); err != nil {
		return err
	}
	return do(`DELETE FROM guest_wall_addresses a WHERE connection_id = $1 AND vmid = $2::int AND who_kind IN ('person', 'container') AND NOT EXISTS (SELECT 1 FROM vdc_subnets s
		LEFT JOIN tenant_network_members m ON m.tenant_network_id = s.tenant_network_id LEFT JOIN vdc_vnets n ON n.id = s.vnet_id WHERE s.id = a.subnet_id AND $3 IN (m.vdc_id, n.vdc_id))`, to, landed, vdc)
}
