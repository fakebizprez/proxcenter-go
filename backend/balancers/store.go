package balancers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// corners are the two places of a balancer on the network of the tenant. A balancer with
// one machine has both as well: the second is for the machine that replaces the first.
var corners = [2]string{"a", "b"}

// corner is a private address. The hardware address belongs to it, and not to a machine.
type corner struct {
	Address netip.Addr
	MAC     string
}

// The states that are stored. A balancer whose work goes on or has failed shows that
// instead, see shown.
const (
	building = "building" // it never served
	serving  = "serving"
	degraded = "degraded" // one of two machines serves
	waiting  = "waiting"  // the last change is not in yet, and the one before serves
	down     = "down"
	unknown  = "unknown" // nobody could look
)

// balancer is one as it is stored.
type balancer struct {
	ID, VDC, Network, PublicIP string
	Name, Note, Size           string
	Machines                   int
	Listeners                  []listener
	Version                    int
	Changed                    int    // the version in which the listeners were changed last
	Wanted                     string // stands for what the machines are to run, see plan
	Corners                    [2]corner
	State, Problem             string
	Seen                       seen
	Run                        string // the last work on it
	CheckedAt, ServedAt        *time.Time
	DeletingAt                 *time.Time
}

const balancerColumns = `b.id, b.vdc_id, b.network_id, b.public_ip_id, b.name, b.note, b.size, b.machines, b.listeners, b.version, b.changed, b.wanted, b.address_a, b.address_b, b.mac_a, b.mac_b, b.state, b.problem, b.seen, b.run_id, b.checked_at, b.served_at, b.deleting_at`

// balancersOf reads the balancers that the rest of a query leaves.
func balancersOf(ctx context.Context, db authz.Querier, rest string, args ...any) ([]balancer, error) {
	rows, err := db.Query(ctx, `SELECT `+balancerColumns+` FROM balancers b `+rest, args...)
	if err != nil {
		return nil, fmt.Errorf("read the balancers: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (b balancer, err error) {
		var at [2]string
		if err := row.Scan(&b.ID, &b.VDC, &b.Network, &b.PublicIP, &b.Name, &b.Note, &b.Size, &b.Machines, &b.Listeners, &b.Version, &b.Changed, &b.Wanted, &at[0], &at[1], &b.Corners[0].MAC, &b.Corners[1].MAC,
			&b.State, &b.Problem, &b.Seen, &b.Run, &b.CheckedAt, &b.ServedAt, &b.DeletingAt); err != nil {
			return b, err
		}
		for i, text := range at {
			if text != "" && err == nil {
				b.Corners[i].Address, err = netip.ParseAddr(text)
			}
		}
		return b, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the balancers: %w", err)
	}
	return all, nil
}

var errNoBalancer = refuse(http.StatusNotFound, "NOT_FOUND", "There is no such load balancer")

// balancerIn finds one of a virtual datacenter. lock is "" or how its row is locked, such
// as " FOR UPDATE".
func balancerIn(ctx context.Context, db authz.Querier, vdc, id, lock string) (balancer, error) {
	all, err := balancersOf(ctx, db, `WHERE b.vdc_id = $1 AND b.id = $2`+lock, vdc, id)
	if err == nil && len(all) == 0 {
		err = errNoBalancer
	}
	if err != nil {
		return balancer{}, err
	}
	return all[0], nil
}

// machine is one of a balancer, in one of its corners.
type machine struct {
	ID, Balancer, Corner, Connection, Node string
	VMID                                   int
	Name, UUID, Template, State            string
	Has, Refused                           string // stand for what it runs, and for what it did not take
	Runs                                   string // the SHA-256 that HAProxy tells
	Ports                                  []int  // that its firewall lets in
	File, Alive                            string // the SHA-256 of the files of HAProxy and keepalived
	Size                                   string
	Old                                    bool // a new one is to take its place
}

func machinesOf(ctx context.Context, db authz.Querier, balancer string) ([]machine, error) {
	return someMachines(ctx, db, `WHERE balancer_id = $1 ORDER BY place`, balancer)
}

func someMachines(ctx context.Context, db authz.Querier, rest string, args ...any) ([]machine, error) {
	rows, err := db.Query(ctx, `SELECT id, balancer_id, place, connection_id, node, vmid, name, uuid, template_id, state, has, refused, runs, ports, file, alive, size, old FROM balancer_machines `+rest, args...)
	if err != nil {
		return nil, fmt.Errorf("read the machines of a balancer: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[machine])
	if err != nil {
		return nil, fmt.Errorf("read the machines of a balancer: %w", err)
	}
	return all, nil
}

// at is the corner of a machine as a number.
func (m *machine) at() int {
	if m.Corner == corners[1] {
		return 1
	}
	return 0
}

// store changes the row of a machine. Its id is $1.
func (m *machine) store(ctx context.Context, db *pgxpool.Pool, set string, args ...any) error {
	if _, err := db.Exec(ctx, `UPDATE balancer_machines SET `+set+` WHERE id = $1`, append([]any{m.ID}, args...)...); err != nil {
		return fmt.Errorf("store a machine of a balancer: %w", err)
	}
	return nil
}

// made is the machine with all that is known of it, for whoever changes or deletes it.
func (m *machine) made(conn proxmox.Connection) *marked.Machine {
	return &marked.Machine{Conn: conn, Kind: "qemu", Node: m.Node, Number: m.VMID, Name: m.Name, Identity: m.UUID, Mark: marked.Mark{Kind: marked.Balancer, Plan: m.Balancer, Run: m.ID}}
}

func duplicate(err error) bool {
	var e *pgconn.PgError
	return errors.As(err, &e) && e.Code == "23505"
}
