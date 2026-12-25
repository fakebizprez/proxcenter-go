// Package incidents keeps the register of what went wrong. docs/incidents.md
// has the design.
package incidents

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	view   = "alerts.view"
	manage = "alerts.manage"
	remove = "admin.settings"

	longestTitle = 200
	longestText  = 20000
	mostAlerts   = 200
)

// Register adds the routes.
func Register(k *api.Kit) {
	row := func(action string) *audit.Route {
		return &audit.Route{Category: "alerts", Action: "incident." + action, ResourceType: "incident", ResourceParam: "id"}
	}
	const path = "/api/v1/incidents"
	k.Path(path, map[string]api.Route{
		"GET":  {Do: list},
		"POST": {Do: add, Audit: &audit.Route{Category: "alerts", Action: "incident.create", ResourceType: "incident", ResourceNameBodyField: "title"}},
	})
	k.Path(path+"/{id}", map[string]api.Route{"GET": {Do: read}, "PATCH": {Do: change, Audit: row("update")}, "DELETE": {Do: drop, Audit: row("delete")}})
	k.Path(path+"/{id}/around", map[string]api.Route{"GET": {Do: around}})
	k.Path(path+"/{id}/report", map[string]api.Route{"GET": {Do: report}})
	k.Path(path+"/{id}/alerts", map[string]api.Route{"POST": {Do: addAlerts, Audit: row("alerts_add")}})
	k.Path(path+"/{id}/alerts/{alert}", map[string]api.Route{"DELETE": {Do: dropAlert, Audit: row("alert_remove")}})
	k.Path(path+"/{id}/entries", map[string]api.Route{"POST": {Do: write, Audit: row("entry_add")}})
	k.Path(path+"/{id}/entries/{entry}", map[string]api.Route{"PATCH": {Do: rewrite, Audit: row("entry_change")}, "DELETE": {Do: erase, Audit: row("entry_remove")}})
}

type incident struct {
	ID       string    `json:"id"`
	Title    string    `json:"title"`
	Severity string    `json:"severity"` // crit, warn or info, as of an alert
	Started  web.Time  `json:"started"`
	Ended    *web.Time `json:"ended"` // nil while it is open
	Cause    string    `json:"cause"`
	Effect   string    `json:"effect"`
	By       string    `json:"by"`
	Created  web.Time  `json:"created"`
	Alerts   int       `json:"alerts"`
	Tasks    int       `json:"tasks"` // that are not done
}

const columns = `i.id, i.title, i.severity, i.started_at, i.ended_at, i.cause, i.effect, i.created_by, i.created_at,
	(SELECT count(*) FROM incident_alerts a WHERE a.incident_id = i.id), (SELECT count(*) FROM incident_entries e WHERE e.incident_id = i.id AND e.kind = 'task' AND e.done_at IS NULL)`

type alert struct {
	ID          string   `json:"id"`
	Fingerprint string   `json:"fingerprint"`
	Severity    string   `json:"severity"`
	Message     string   `json:"message"`
	First       web.Time `json:"first"`
	Last        web.Time `json:"last"`
	Status      string   `json:"status"` // "deleted" when only this copy is left
}

type entry struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"` // note, task or event
	Text     string    `json:"text"`
	At       web.Time  `json:"at"`
	AuthorID string    `json:"authorId"`
	Author   string    `json:"author"`
	Edited   *web.Time `json:"edited"`
	Done     *web.Time `json:"done"`
	DoneBy   string    `json:"doneBy"`
}

func bad(text string) error { return api.Refuse(http.StatusBadRequest, text) }

var errNone = api.Refuse(http.StatusNotFound, "No such incident")

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

func list(c *api.Call) error {
	if err := c.CanGlobally(view); err != nil {
		return err
	}
	state := cmp.Or(c.R.URL.Query().Get("state"), "all")
	if !slices.Contains([]string{"all", "open", "solved"}, state) {
		return bad("The state is open, solved or all")
	}
	rows, err := c.DB.Query(c.Context(), `SELECT `+columns+` FROM incidents i WHERE tenant_id = $1 AND ($2 = 'all' OR ($2 = 'open') = (ended_at IS NULL))
		ORDER BY ended_at IS NOT NULL, started_at DESC, id LIMIT 500`, c.Caller.Tenant, state)
	if err != nil {
		return fmt.Errorf("list the incidents: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[incident])
	if err != nil {
		return fmt.Errorf("list the incidents: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": append([]incident{}, all...)})
}

// find reads an incident of the caller's tenant.
func find(c *api.Call, permission string) (incident, error) {
	if err := c.CanGlobally(permission); err != nil {
		return incident{}, err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT `+columns+` FROM incidents i WHERE id = $1 AND tenant_id = $2`, c.Param("id"), c.Caller.Tenant)
	if err != nil {
		return incident{}, fmt.Errorf("read an incident: %w", err)
	}
	i, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[incident])
	if errors.Is(err, pgx.ErrNoRows) {
		return i, errNone
	}
	return i, err
}

func alertsOf(c *api.Call, id string) ([]alert, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT a.alert_id, a.fingerprint, a.severity, coalesce(f.message, a.message), a.first_seen_at, coalesce(f.last_seen_at, a.last_seen_at), coalesce(f.status, 'deleted')
		FROM incident_alerts a LEFT JOIN frontend_alerts f ON f.id = a.alert_id AND f.tenant_id = $2 WHERE a.incident_id = $1 ORDER BY a.first_seen_at, a.alert_id`, id, c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[alert])
	return append([]alert{}, all...), err
}

func read(c *api.Call) error {
	i, err := find(c, view)
	if err != nil {
		return err
	}
	alerts, entries, err := details(c, i.ID)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"incident": i, "alerts": alerts, "entries": entries}})
}

// details reads the alerts and notes of an incident.
func details(c *api.Call, id string) ([]alert, []entry, error) {
	alerts, err := alertsOf(c, id)
	if err != nil {
		return nil, nil, fmt.Errorf("read the alerts of an incident: %w", err)
	}
	rows, err := c.DB.Query(c.Context(), `SELECT id, kind, text, at, author_id, author, edited_at, done_at, done_by FROM incident_entries WHERE incident_id = $1 ORDER BY at, id`, id)
	if err != nil {
		return nil, nil, fmt.Errorf("read the notes of an incident: %w", err)
	}
	entries, err := pgx.CollectRows(rows, pgx.RowToStructByPos[entry])
	if err != nil {
		return nil, nil, fmt.Errorf("read the notes of an incident: %w", err)
	}
	return alerts, append([]entry{}, entries...), nil
}

var severities = []string{"info", "warn", "crit"}

func titled(text string) (string, error) {
	text = strings.TrimSpace(text)
	if text == "" || utf8.RuneCountInString(text) > longestTitle {
		return "", bad("Give the incident a title of up to 200 letters")
	}
	return text, nil
}

func worded(text string) error {
	if utf8.RuneCountInString(text) > longestText {
		return bad("The text is too long")
	}
	return nil
}

// copyAlerts adds alerts of the tenant to an incident, and returns the ones it
// did not have yet.
func copyAlerts(c *api.Call, tx pgx.Tx, id string, wanted []string) ([]alert, error) {
	if len(wanted) > mostAlerts {
		return nil, bad("That are too many alerts")
	}
	var known int
	if err := tx.QueryRow(c.Context(), `SELECT count(*) FROM frontend_alerts WHERE id = ANY($1) AND tenant_id = $2`, wanted, c.Caller.Tenant).Scan(&known); err != nil {
		return nil, err
	}
	slices.Sort(wanted)
	if known != len(slices.Compact(wanted)) {
		return nil, api.Refuse(http.StatusNotFound, "An alert is not there any more")
	}
	rows, err := tx.Query(c.Context(), `INSERT INTO incident_alerts (incident_id, alert_id, fingerprint, severity, message, first_seen_at, last_seen_at)
		SELECT $1, id, fingerprint, severity, message, first_seen_at, last_seen_at FROM frontend_alerts WHERE id = ANY($2) AND tenant_id = $3
		ON CONFLICT DO NOTHING RETURNING alert_id, fingerprint, severity, message, first_seen_at, last_seen_at, ''`, id, wanted, c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[alert])
}

// put writes a note, a task or what happened.
func put(c *api.Call, tx pgx.Tx, incident, kind, text string) (string, error) {
	id := ids.CUID()
	_, err := tx.Exec(c.Context(), `INSERT INTO incident_entries (id, incident_id, kind, text, at, author_id, author) SELECT $1, $2, $3, $4, $5, $6, coalesce(nullif((SELECT name FROM users WHERE id = $6), ''), $7)`,
		id, incident, kind, text, time.Now().UTC(), c.Caller.UserID, c.Caller.Email)
	return id, err
}

func add(c *api.Call) error {
	if err := c.CanGlobally(manage); err != nil {
		return err
	}
	var in struct {
		Title    string     `json:"title"`
		Severity string     `json:"severity"`
		Started  *time.Time `json:"started"`
		Alerts   []string   `json:"alerts"`
	}
	if err := c.Decode(&in); err != nil {
		return bad("The request cannot be read")
	}
	title, err := titled(in.Title)
	if err != nil {
		return err
	}
	if in.Severity != "" && !slices.Contains(severities, in.Severity) {
		return bad("The severity is info, warn or crit")
	}
	if in.Started != nil && in.Started.After(now().Add(time.Minute)) {
		return bad("An incident cannot begin later than now")
	}
	id := ids.CUID()
	err = c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(c.Context(), `INSERT INTO incidents (id, tenant_id, title, severity, started_at, created_by, created_at)
			SELECT $1, $2, $3, $4, $5, coalesce(nullif((SELECT name FROM users WHERE id = $6), ''), $7), $5`, id, c.Caller.Tenant, title, cmp.Or(in.Severity, "warn"), now(), c.Caller.UserID, c.Caller.Email); err != nil {
			return err
		}
		began, worst := now(), "info"
		if len(in.Alerts) > 0 {
			alerts, err := copyAlerts(c, tx, id, in.Alerts)
			if err != nil {
				return err
			}
			for _, a := range alerts {
				if a.First.Before(began) {
					began = a.First.Time
				}
				if slices.Index(severities, a.Severity) > slices.Index(severities, worst) {
					worst = a.Severity
				}
			}
		} else {
			worst = "warn"
		}
		if in.Started != nil {
			began = in.Started.UTC()
		}
		if _, err := tx.Exec(c.Context(), `UPDATE incidents SET started_at = $2, severity = $3 WHERE id = $1`, id, began, cmp.Or(in.Severity, worst)); err != nil {
			return err
		}
		_, err := put(c, tx, id, "event", "The incident was opened.")
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, map[string]any{"data": map[string]string{"id": id}})
}

func change(c *api.Call) error {
	i, err := find(c, manage)
	if err != nil {
		return err
	}
	var in struct {
		Title    *string    `json:"title"`
		Severity *string    `json:"severity"`
		Cause    *string    `json:"cause"`
		Effect   *string    `json:"effect"`
		Started  *time.Time `json:"started"`
		Ended    *time.Time `json:"ended"`
		Open     *bool      `json:"open"`
	}
	if err := c.Decode(&in); err != nil {
		return bad("The request cannot be read")
	}
	next := i
	if in.Title != nil {
		if next.Title, err = titled(*in.Title); err != nil {
			return err
		}
	}
	if in.Severity != nil {
		if next.Severity = *in.Severity; !slices.Contains(severities, next.Severity) {
			return bad("The severity is info, warn or crit")
		}
	}
	for _, text := range []struct {
		to   *string
		from *string
	}{{&next.Cause, in.Cause}, {&next.Effect, in.Effect}} {
		if text.from != nil {
			if err := worded(*text.from); err != nil {
				return err
			}
			*text.to = strings.TrimSpace(*text.from)
		}
	}
	if in.Started != nil {
		next.Started = web.Time{Time: in.Started.UTC()}
	}
	switch {
	case in.Open != nil && *in.Open:
		next.Ended = nil
	case in.Ended != nil:
		next.Ended = &web.Time{Time: in.Ended.UTC()}
	case in.Open != nil && next.Ended == nil:
		next.Ended = &web.Time{Time: now()}
	}
	if next.Started.After(now().Add(time.Minute)) || next.Ended != nil && (next.Ended.After(now().Add(time.Minute)) || next.Ended.Before(next.Started.Time)) {
		return bad("The incident ends after it began, and neither is later than now")
	}
	event := ""
	switch {
	case i.Ended == nil && next.Ended != nil:
		event = "The incident was solved."
	case i.Ended != nil && next.Ended == nil:
		event = "The incident was opened again."
	}
	err = c.Tx(func(tx pgx.Tx) error {
		var ended *time.Time
		if next.Ended != nil {
			ended = &next.Ended.Time
		}
		tag, err := tx.Exec(c.Context(), `UPDATE incidents SET title = $3, severity = $4, cause = $5, effect = $6, started_at = $7, ended_at = $8 WHERE id = $1 AND tenant_id = $2`,
			i.ID, c.Caller.Tenant, next.Title, next.Severity, next.Cause, next.Effect, next.Started.Time, ended)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNone
		}
		if event != "" {
			_, err = put(c, tx, i.ID, "event", event)
		}
		return err
	})
	if err != nil {
		return err
	}
	return done(c)
}

func done(c *api.Call) error { return c.JSON(http.StatusOK, map[string]bool{"success": true}) }

func drop(c *api.Call) error {
	i, err := find(c, manage)
	if err != nil {
		return err
	}
	if err := c.CanGlobally(remove); err != nil {
		return err
	}
	if _, err := c.DB.Exec(c.Context(), `DELETE FROM incidents WHERE id = $1 AND tenant_id = $2`, i.ID, c.Caller.Tenant); err != nil {
		return fmt.Errorf("delete an incident: %w", err)
	}
	return done(c)
}

func addAlerts(c *api.Call) error {
	i, err := find(c, manage)
	if err != nil {
		return err
	}
	var in struct {
		Alerts []string `json:"alerts"`
	}
	if err := c.Decode(&in); err != nil || len(in.Alerts) == 0 {
		return bad("Name the alerts")
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		added, err := copyAlerts(c, tx, i.ID, in.Alerts)
		for _, a := range added {
			if err == nil {
				_, err = put(c, tx, i.ID, "event", "An alert was added: "+a.Message)
			}
		}
		return err
	}); err != nil {
		return err
	}
	return done(c)
}

func dropAlert(c *api.Call) error {
	i, err := find(c, manage)
	if err != nil {
		return err
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		var message string
		err := tx.QueryRow(c.Context(), `DELETE FROM incident_alerts WHERE incident_id = $1 AND alert_id = $2 RETURNING message`, i.ID, c.Param("alert")).Scan(&message)
		if errors.Is(err, pgx.ErrNoRows) {
			return api.Refuse(http.StatusNotFound, "The incident has no such alert")
		}
		if err == nil {
			_, err = put(c, tx, i.ID, "event", "An alert was taken out: "+message)
		}
		return err
	}); err != nil {
		return err
	}
	return done(c)
}

func write(c *api.Call) error {
	i, err := find(c, manage)
	if err != nil {
		return err
	}
	var in struct {
		Kind string `json:"kind"`
		Text string `json:"text"`
	}
	if err := c.Decode(&in); err != nil {
		return bad("The request cannot be read")
	}
	in.Text = strings.TrimSpace(in.Text)
	if in.Kind != "note" && in.Kind != "task" || in.Text == "" {
		return bad("Write a note or a task")
	}
	if err := worded(in.Text); err != nil {
		return err
	}
	var id string
	if err := c.Tx(func(tx pgx.Tx) (err error) { id, err = put(c, tx, i.ID, in.Kind, in.Text); return err }); err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, map[string]any{"data": map[string]string{"id": id}})
}

// own reads an entry for a change, and refuses what the server noted.
func own(c *api.Call, tx pgx.Tx, incident string) (kind, author string, err error) {
	err = tx.QueryRow(c.Context(), `SELECT kind, author_id FROM incident_entries WHERE id = $1 AND incident_id = $2 FOR UPDATE`, c.Param("entry"), incident).Scan(&kind, &author)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", api.Refuse(http.StatusNotFound, "The incident has no such note")
	}
	if err == nil && kind == "event" {
		return "", "", api.Refuse(http.StatusForbidden, "What the server noted stays as it is")
	}
	return kind, author, err
}

func rewrite(c *api.Call) error {
	i, err := find(c, manage)
	if err != nil {
		return err
	}
	var in struct {
		Text *string `json:"text"`
		Done *bool   `json:"done"`
	}
	if err := c.Decode(&in); err != nil {
		return bad("The request cannot be read")
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		kind, author, err := own(c, tx, i.ID)
		if err != nil {
			return err
		}
		if in.Text != nil {
			text := strings.TrimSpace(*in.Text)
			if kind == "note" && author != c.Caller.UserID {
				return api.Refuse(http.StatusForbidden, "Only its author can change a note")
			}
			if text == "" {
				return bad("Write something")
			}
			if err := worded(text); err != nil {
				return err
			}
			if _, err := tx.Exec(c.Context(), `UPDATE incident_entries SET text = $2, edited_at = $3 WHERE id = $1`, c.Param("entry"), text, now()); err != nil {
				return err
			}
		}
		if in.Done == nil {
			return nil
		}
		if kind != "task" {
			return bad("Only a task can be done")
		}
		_, err = tx.Exec(c.Context(), `UPDATE incident_entries SET done_at = CASE WHEN $2 THEN coalesce(done_at, $3::timestamp) END,
			done_by = CASE WHEN NOT $2 THEN '' WHEN done_at IS NULL THEN coalesce(nullif((SELECT name FROM users WHERE id = $4), ''), $5) ELSE done_by END WHERE id = $1`, c.Param("entry"), *in.Done, now(), c.Caller.UserID, c.Caller.Email)
		return err
	}); err != nil {
		return err
	}
	return done(c)
}

func erase(c *api.Call) error {
	i, err := find(c, manage)
	if err != nil {
		return err
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		_, author, err := own(c, tx, i.ID)
		if err != nil {
			return err
		}
		if author != c.Caller.UserID {
			if err := c.CanGlobally(remove); err != nil {
				return err
			}
		}
		_, err = tx.Exec(c.Context(), `DELETE FROM incident_entries WHERE id = $1`, c.Param("entry"))
		return err
	}); err != nil {
		return err
	}
	return done(c)
}
