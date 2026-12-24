package filerestore

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// line is a line of the log of a job.
type line struct {
	At    web.Time `json:"at"`
	Level string   `json:"level"` // "info", "warn" or "error"
	Text  string   `json:"msg"`
}

const mostLines = 200

// record is a job as the API shows it.
type record struct {
	ID          string          `json:"id"`
	Status      string          `json:"status"`
	Method      string          `json:"method"`
	System      *string         `json:"guestOs"`
	Connection  string          `json:"connectionId"`
	Node        string          `json:"node"`
	VMID        int             `json:"vmid"`
	Type        string          `json:"guestType"`
	Name        *string         `json:"guestName"`
	Source      json.RawMessage `json:"source"`
	Items       json.RawMessage `json:"items"`
	Destination json.RawMessage `json:"destination"`
	Conflict    string          `json:"conflict"`
	Done        int64           `json:"bytesDone"`
	Read        int64           `json:"bytesRead"`
	Total       *int64          `json:"bytesTotal"`
	Files       int             `json:"filesDone"`
	Skipped     int             `json:"filesSkipped"`
	Failed      int             `json:"filesFailed"`
	Current     *string         `json:"currentPath"`
	Error       *string         `json:"error"`
	Log         json.RawMessage `json:"log"`
	Email       *string         `json:"createdByEmail"`
	Created     web.Time        `json:"createdAt"`
	Started     *web.Time       `json:"startedAt"`
	Completed   *web.Time       `json:"completedAt"`

	updated time.Time
}

const recordColumns = `id, status, method, guest_os, connection_id, node, vmid, guest_type, guest_name, source, items, destination, conflict,
	bytes_done, bytes_read, bytes_total, files_done, files_skipped, files_failed, current_path, error, log, created_by_email, created_at, started_at, completed_at, updated_at`

func scanRecord(r pgx.CollectableRow) (j record, err error) {
	err = r.Scan(&j.ID, &j.Status, &j.Method, &j.System, &j.Connection, &j.Node, &j.VMID, &j.Type, &j.Name, &j.Source, &j.Items, &j.Destination, &j.Conflict,
		&j.Done, &j.Read, &j.Total, &j.Files, &j.Skipped, &j.Failed, &j.Current, &j.Error, &j.Log, &j.Email, &j.Created, &j.Started, &j.Completed, &j.updated)
	if len(j.Log) == 0 || j.Log[0] != '[' {
		j.Log = json.RawMessage("[]")
	}
	return j, err
}

const (
	// ended and open are the states of a job, for SQL.
	ended = `('completed', 'completed_with_errors', 'failed', 'cancelled')`
	open  = `('queued', 'running')`

	interrupted = "Interrupted (ProxCenter restarted)"
	// silence is how long a job of nobody may say nothing.
	silence = 2 * time.Minute
)

func (j record) over() bool { return j.Status != "queued" && j.Status != "running" }

// withLine adds a line to a stored log.
func withLine(log json.RawMessage, level, text string, at time.Time) json.RawMessage {
	var lines []json.RawMessage
	_ = json.Unmarshal(log, &lines)
	added, _ := json.Marshal(line{web.Time{Time: at}, level, text})
	lines = append(lines, added)
	out, _ := json.Marshal(lines[max(0, len(lines)-mostLines):])
	return out
}

// lost reports whether a job was cut off when a server stopped: no job of this
// server, and no sign of life.
func (a *area) lost(j record, now time.Time) bool {
	return !j.over() && !a.jobs.has(j.ID) && now.Sub(j.updated) > silence
}

// interrupt marks a job as cut off, in the answer only: tidy stores it.
func (j *record) interrupt(now time.Time) {
	why := interrupted
	j.Status, j.Error, j.Completed = "failed", &why, &web.Time{Time: now}
	j.Log = withLine(j.Log, "error", interrupted, now)
}

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// find returns a job of a tenant.
func find(ctx context.Context, k *api.Kit, tenant, id string) (record, error) {
	rows, err := k.DB.Query(ctx, `SELECT `+recordColumns+` FROM guest_file_restore_jobs WHERE id = $1 AND tenant_id = $2`, id, tenant)
	if err != nil {
		return record{}, err
	}
	j, err := pgx.CollectExactlyOneRow(rows, scanRecord)
	if errors.Is(err, pgx.ErrNoRows) {
		return j, api.Refuse(404, "Job not found")
	}
	return j, err
}

// tidy closes the jobs that a stopped server left, and deletes old ones.
func (a *area) tidy(ctx context.Context, k *api.Kit) error {
	rows, err := k.DB.Query(ctx, `SELECT `+recordColumns+` FROM guest_file_restore_jobs WHERE status IN `+open)
	if err != nil {
		return err
	}
	jobs, err := pgx.CollectRows(rows, scanRecord)
	if err != nil {
		return err
	}
	at := now()
	for _, j := range jobs {
		if !a.lost(j, at) {
			continue
		}
		_, err := k.DB.Exec(ctx, `UPDATE guest_file_restore_jobs SET status = 'failed', error = $2, completed_at = $3, updated_at = $3, log = $4::text::jsonb WHERE id = $1 AND status IN `+open+` AND updated_at = $5`,
			j.ID, interrupted, at, string(withLine(j.Log, "error", interrupted, at)), j.updated)
		if err != nil {
			return err
		}
	}
	s, err := settings.LoadGuestRestore(ctx, k.DB)
	if err != nil {
		return err
	}
	_, err = k.DB.Exec(ctx, `DELETE FROM guest_file_restore_jobs WHERE created_at < $1 AND status IN `+ended, at.AddDate(0, 0, -s.KeepDays))
	return err
}

// keepTidy runs tidy every hour, and first when the jobs a restart cut off can be
// told from the others.
func (a *area) keepTidy(ctx context.Context, k *api.Kit) {
	next := time.NewTimer(silence + time.Minute)
	defer next.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-next.C:
		}
		if err := a.tidy(ctx, k); err != nil && ctx.Err() == nil {
			k.Log.Error("cannot tidy the file restore jobs", "error", err)
		}
		next.Reset(time.Hour)
	}
}
