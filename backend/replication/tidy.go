package replication

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// rest is a run that is over and may have left a machine or a backup.
type rest struct {
	ID, Kind, State       string
	VMID                  int
	Status                string
	SourceNode, Storage   string
	BackupTask, Restore   string
	Archive, Machine      string // their states
	Number                int
	Node                  string
	Current, Held, Leaves bool
}

const tryAgain = 10 * time.Minute

// tidy deletes the machines and backups of a plan that are not needed any more:
// older copies, what a failed run left, and all of a guest that leaves the plan.
// It deletes only what carries the mark of its run.
func (e *engine) tidy(ctx context.Context, p plan) error {
	rows, err := e.kit.DB.Query(ctx, `SELECT r.id, g.kind, g.state, r.vmid, r.status, coalesce(r.source_node, ''), coalesce(r.storage, ''), coalesce(r.backup_task, ''), coalesce(r.restore_task, ''),
			r.archive_state, r.machine_state, coalesce(r.machine, 0), coalesce(r.machine_node, ''), coalesce(g.copy_id = r.id, false), `+held+`, g.state = 'leaving'
		FROM replication_runs r JOIN replication_guests g ON g.plan_id = r.plan_id AND g.vmid = r.vmid
		WHERE r.plan_id = $1 AND r.status IN ('done', 'failed', 'interrupted') AND (r.machine_state IN ('asked', 'there', 'going') OR r.archive_state IN ('asked', 'there')) ORDER BY r.created_at DESC, r.id DESC`, p.ID)
	if err != nil {
		return fmt.Errorf("find what a plan left: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[rest])
	if err != nil {
		return fmt.Errorf("find what a plan left: %w", err)
	}
	kept := map[int]int{} // good backups of a guest that stay
	for _, r := range all {
		machine := r.Machine == "asked" || r.Machine == "there" || r.Machine == "going"
		machine = machine && (!r.Current || r.Leaves) && !r.Held
		archive := r.Archive == "asked" || r.Archive == "there"
		if archive && !r.Leaves && r.Status == "done" && kept[r.VMID] < p.Keep {
			kept[r.VMID]++
			archive = false
		}
		e.mu.Lock()
		later := time.Now().Before(e.again[r.ID])
		e.mu.Unlock()
		if !machine && !archive || later {
			continue
		}
		var no1, no2 error
		if machine {
			no1 = e.dropMachine(ctx, p, r)
		}
		if archive {
			no2 = e.dropArchive(ctx, p, r)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var why *string
		e.mu.Lock()
		if delete(e.again, r.ID); no1 != nil || no2 != nil {
			e.again[r.ID] = time.Now().Add(tryAgain)
			text := cut(strings.TrimSpace(textOf(no1) + "\n" + textOf(no2)))
			why = &text
			e.kit.Log.Warn("something of a replication plan could not be deleted", "plan", p.ID, "run", r.ID, "error", errors.Join(no1, no2))
		}
		e.mu.Unlock()
		if _, err := e.kit.DB.Exec(ctx, `UPDATE replication_runs SET left_why = $2 WHERE id = $1 AND left_why IS DISTINCT FROM $2`, r.ID, why); err != nil {
			return err
		}
	}
	if _, err := e.kit.DB.Exec(ctx, `DELETE FROM replication_guests g WHERE g.plan_id = $1 AND g.state = 'leaving' AND NOT EXISTS (SELECT 1 FROM replication_runs r WHERE r.plan_id = g.plan_id AND r.vmid = g.vmid
		AND (r.status IN ('backup', 'restore') OR r.machine_state IN ('asked', 'there', 'going') OR r.archive_state IN ('asked', 'there')))`, p.ID); err != nil {
		return err
	}
	_, err = e.kit.DB.Exec(ctx, `DELETE FROM replication_plans p WHERE id = $1 AND leaving AND NOT EXISTS (SELECT 1 FROM replication_guests g WHERE g.plan_id = p.id)`, p.ID)
	return err
}

func textOf(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// record writes a deletion by the server itself into the audit log.
func (e *engine) record(ctx context.Context, p plan, r rest, kind, id, connection string) {
	if _, err := e.kit.Audit.Record(ctx, audit.Entry{Action: "delete", Category: "replication", ResourceType: kind, ResourceID: id, Tenant: p.Tenant,
		Details: map[string]any{"plan": p.Name, "planId": p.ID, "run": r.ID, "guest": r.VMID, "connectionId": connection}}); err != nil {
		e.kit.Log.Error("cannot record a deletion", "plan", p.ID, "run", r.ID, "error", err)
	}
}

// dropMachine deletes the machine of a run. nil means that nothing of it is left.
func (e *engine) dropMachine(ctx context.Context, p plan, r rest) error {
	// A recovery that wants the machine locks the same row first.
	free := false
	err := pgx.BeginFunc(ctx, e.kit.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM replication_guests WHERE plan_id = $1 AND vmid = $2 FOR UPDATE`, p.ID, r.VMID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE replication_runs r SET machine_state = 'going' WHERE r.id = $1 AND r.machine_state IN ('asked', 'there', 'going') AND NOT `+held+`
			AND NOT EXISTS (SELECT 1 FROM replication_guests g WHERE g.plan_id = r.plan_id AND g.vmid = r.vmid AND g.copy_id = r.id AND g.state <> 'leaving')`, r.ID)
		free = err == nil && tag.RowsAffected() == 1
		return err
	})
	if err != nil || !free {
		return err
	}
	to, err := e.open(ctx, p, p.Target)
	if err != nil {
		return err
	}
	if r.Restore != "" && r.Status != "done" { // a run that is done saw its end
		if runs, err := marked.Runs(ctx, e.kit.Proxmox, to, r.Node, r.Restore); err != nil {
			return fmt.Errorf("The task that made machine %d cannot be read: %w", r.Number, err)
		} else if runs {
			return fmt.Errorf("Machine %d is still being restored", r.Number)
		}
	}
	m := marked.Machine{Conn: to, Kind: r.Kind, Node: r.Node, Number: r.Number, Mark: markOf(p.ID, r.ID)}
	switch err := m.Remove(ctx, e.kit.Proxmox, false); {
	case errors.Is(err, marked.ErrForeign):
		e.kit.Log.Warn("a machine without the mark has the number of a copy and is left alone", "plan", p.ID, "run", r.ID, "connection", to.ID, "vmid", r.Number)
	case err != nil:
		return err
	default:
		e.record(ctx, p, r, r.Kind, strconv.Itoa(r.Number), to.ID)
	}
	_, err = e.kit.DB.Exec(ctx, `UPDATE replication_runs SET machine_state = 'gone' WHERE id = $1`, r.ID)
	return err
}

// dropArchive deletes the backup of a run.
func (e *engine) dropArchive(ctx context.Context, p plan, r rest) error {
	from, err := e.open(ctx, p, p.Source)
	if err != nil {
		return err
	}
	if r.BackupTask != "" {
		if runs, err := marked.Runs(ctx, e.kit.Proxmox, from, r.SourceNode, r.BackupTask); err == nil && runs {
			return fmt.Errorf("A backup of %d still runs", r.VMID)
		}
	}
	node, err := e.nodeFor(ctx, from, r.SourceNode)
	if err != nil {
		return err
	}
	saved, err := archiveOf(ctx, e.kit.Proxmox, from, node, r.Storage, r.VMID, markOf(p.ID, r.ID))
	if err != nil {
		return fmt.Errorf("The backups of %d on %s cannot be read: %w", r.VMID, r.Storage, err)
	}
	if saved != nil {
		volume := loose.Text(saved["volid"])
		raw, err := e.kit.Proxmox.PVE(ctx, from, proxmox.Request{Method: http.MethodDelete, Path: "/nodes/" + proxmox.Escape(node) + "/storage/" + proxmox.Escape(r.Storage) + "/content/" + proxmox.Escape(volume)})
		if task := strings.Trim(string(raw), `"`); err == nil && proxmox.TaskNode(task) != "" {
			err = marked.Wait(ctx, e.kit.Proxmox, from, node, task)
		}
		if err != nil {
			if saved, look := archiveOf(ctx, e.kit.Proxmox, from, node, r.Storage, r.VMID, markOf(p.ID, r.ID)); look != nil || saved != nil {
				return fmt.Errorf("The backup %s was not deleted: %w", volume, err)
			}
		}
		e.record(ctx, p, r, "backup", volume, from.ID)
	}
	_, err = e.kit.DB.Exec(ctx, `UPDATE replication_runs SET archive_state = 'gone' WHERE id = $1`, r.ID)
	return err
}

// nodeFor returns the node that made a backup if it is online, and another one
// that is otherwise.
func (e *engine) nodeFor(ctx context.Context, conn proxmox.Connection, wanted string) (string, error) {
	rows, err := proxmox.Get[[]object](ctx, e.kit.Proxmox, conn, "/nodes")
	if err != nil {
		return "", err
	}
	other := ""
	for _, row := range rows {
		if row["status"] != "online" {
			continue
		}
		if other = loose.Text(row["node"]); other == wanted {
			break
		}
	}
	if other == "" {
		return "", errors.New("No node of the source cluster is online")
	}
	return other, nil
}
