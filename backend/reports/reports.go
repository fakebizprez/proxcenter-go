// Package reports writes files about the infrastructure, and sends them by
// e-mail. docs/reports.md has the design.
package reports

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the zones of the readers, on a server that has none
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	view   = "reports.view"
	manage = "reports.manage"

	mostRecipients = 20
	mostMailings   = 100
	leaseTime      = 10 * time.Minute
	longest        = 4 * time.Minute // for one report, less than the lease
)

// Register adds the routes and the job that sends.
func Register(k *api.Kit) {
	row := func(action string) *audit.Route {
		return &audit.Route{Category: "alerts", Action: "report." + action, ResourceType: "report_mailing", ResourceParam: "id"}
	}
	const path = "/api/v1/reports"
	k.Path(path+"/file", map[string]api.Route{"GET": {Do: file}})
	k.Path(path+"/mailings", map[string]api.Route{
		"GET":  {Do: list},
		"POST": {Do: add, Audit: &audit.Route{Category: "alerts", Action: "report.create", ResourceType: "report_mailing", ResourceNameBodyField: "name"}},
	})
	k.Path(path+"/mailings/{id}", map[string]api.Route{"PUT": {Do: change, Audit: row("update")}, "DELETE": {Do: remove, Audit: row("delete")}})
	k.Path(path+"/mailings/{id}/send", map[string]api.Route{"POST": {Do: sendNow, Audit: row("send")}})
	k.Background(func(ctx context.Context) {
		l := lease.New(k.DB, k.Getenv, "reports", leaseTime)
		defer l.Release()
		lease.Every(ctx, 50*time.Second, time.Minute, func(ctx context.Context) {
			if err := sendDue(ctx, k, l.Take, time.Now().UTC()); err != nil && ctx.Err() == nil {
				k.Log.Error("cannot send reports", "error", err)
			}
		})
	})
}

func bad(text string) error { return api.Refuse(http.StatusBadRequest, text) }

var errNone = api.Refuse(http.StatusNotFound, "No such report")

// may refuses who does not hold a permission for the whole tenant, and tenants
// without clusters of their own.
func may(c *api.Call, permission string) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	return c.CanGlobally(permission)
}

// mailing is a report that is sent again and again.
type mailing struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Parts      []string  `json:"parts"`
	Recipients []string  `json:"recipients"`
	Every      string    `json:"every"` // day, week or month
	Day        int       `json:"day"`   // of the week from Monday, 1, or of the month
	Hour       int       `json:"hour"`
	Zone       string    `json:"zone"`
	Enabled    bool      `json:"enabled"`
	Owner      string    `json:"-"`
	OwnerName  string    `json:"owner"`
	Next       web.Time  `json:"next"`
	Last       *web.Time `json:"last"`
	Error      string    `json:"error"` // of the last time, empty when it went out
	Tenant     string    `json:"-"`
}

const columns = `m.id, m.name, m.parts, m.recipients, m.every, m.day, m.hour, m.zone, m.enabled, m.owner_id,
	coalesce((SELECT coalesce(nullif(name, ''), email) FROM users WHERE id = m.owner_id), ''), m.next_at, m.last_at, m.last_error, m.tenant_id`

func read(ctx context.Context, k *api.Kit, rest string, args ...any) ([]mailing, error) {
	rows, err := k.DB.Query(ctx, `SELECT `+columns+` FROM report_mailings m `+rest, args...)
	if err != nil {
		return nil, fmt.Errorf("read the reports that are sent: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[mailing])
	if err != nil {
		return nil, fmt.Errorf("read the reports that are sent: %w", err)
	}
	return append([]mailing{}, all...), nil
}

func list(c *api.Call) error {
	if err := may(c, view); err != nil {
		return err
	}
	all, err := read(c.Context(), c.Kit, `WHERE m.tenant_id = $1 ORDER BY m.name, m.id`, c.Caller.Tenant)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": all})
}

func find(c *api.Call) (mailing, error) {
	if err := may(c, manage); err != nil {
		return mailing{}, err
	}
	all, err := read(c.Context(), c.Kit, `WHERE m.id = $1 AND m.tenant_id = $2`, c.Param("id"), c.Caller.Tenant)
	if err != nil {
		return mailing{}, err
	}
	if len(all) == 0 {
		return mailing{}, errNone
	}
	return all[0], nil
}

// decode reads a mailing and checks it.
func decode(c *api.Call) (m mailing, err error) {
	if err := c.Decode(&m); err != nil {
		return m, bad("The request cannot be read")
	}
	m.Name = strings.TrimSpace(m.Name)
	if m.Name == "" || utf8.RuneCountInString(m.Name) > 100 || strings.ContainsFunc(m.Name, func(r rune) bool { return r < ' ' }) {
		return m, bad("Give the report a name of up to 100 letters")
	}
	if m.Parts, err = known(m.Parts); err != nil {
		return m, err
	}
	var to []string
	for _, one := range m.Recipients {
		a, err := mail.ParseAddress(strings.TrimSpace(one))
		if err != nil || a.Name != "" || strings.ContainsAny(a.Address, "\r\n ,;<>\"") {
			return m, bad("“" + one + "” is not an e-mail address")
		}
		if !slices.Contains(to, a.Address) {
			to = append(to, a.Address)
		}
	}
	if m.Recipients = to; len(to) == 0 || len(to) > mostRecipients {
		return m, bad("Name 1 to 20 people who get the report")
	}
	last := map[string]int{"day": 1, "week": 7, "month": 28}[m.Every]
	if m.Every == "day" {
		m.Day = 1
	}
	if last == 0 || m.Day < 1 || m.Day > last || m.Hour < 0 || m.Hour > 23 {
		return m, bad("Say when the report is sent: each day, on day 1 to 7 of the week or on day 1 to 28 of the month, at an hour from 0 to 23")
	}
	if _, err := zone(m.Zone); err != nil {
		return m, bad("The time zone is not known")
	}
	m.Next = web.Time{Time: next(m, time.Now())}
	return m, nil
}

func zone(name string) (*time.Location, error) {
	if name == "" || name == "Local" {
		return nil, errors.New("no zone")
	}
	return time.LoadLocation(name)
}

// next is the first time after now that a mailing is due.
func next(m mailing, now time.Time) time.Time {
	in, err := zone(m.Zone)
	if err != nil {
		in = time.UTC
	}
	local := now.In(in)
	for days := 0; ; days++ {
		at := time.Date(local.Year(), local.Month(), local.Day()+days, m.Hour, 0, 0, 0, in)
		weekday := (int(at.Weekday())+6)%7 + 1
		if at.After(now) && (m.Every == "day" || m.Every == "week" && weekday == m.Day || m.Every == "month" && at.Day() == m.Day) {
			return at.UTC()
		}
	}
}

func add(c *api.Call) error {
	if err := may(c, manage); err != nil {
		return err
	}
	m, err := decode(c)
	if err != nil {
		return err
	}
	id := ids.CUID()
	tag, err := c.DB.Exec(c.Context(), `INSERT INTO report_mailings (id, tenant_id, name, parts, recipients, every, day, hour, zone, enabled, owner_id, next_at)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12 WHERE (SELECT count(*) FROM report_mailings WHERE tenant_id = $2) < $13`,
		id, c.Caller.Tenant, m.Name, m.Parts, m.Recipients, m.Every, m.Day, m.Hour, m.Zone, m.Enabled, c.Caller.UserID, m.Next.Time, mostMailings)
	if err != nil {
		return fmt.Errorf("save a report: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return bad("There are too many reports already")
	}
	return c.JSON(http.StatusCreated, map[string]any{"data": map[string]string{"id": id}})
}

func change(c *api.Call) error {
	old, err := find(c)
	if err != nil {
		return err
	}
	m, err := decode(c)
	if err != nil {
		return err
	}
	if _, err := c.DB.Exec(c.Context(), `UPDATE report_mailings SET name = $3, parts = $4, recipients = $5, every = $6, day = $7, hour = $8, zone = $9, enabled = $10, owner_id = $11, next_at = $12
		WHERE id = $1 AND tenant_id = $2`, old.ID, c.Caller.Tenant, m.Name, m.Parts, m.Recipients, m.Every, m.Day, m.Hour, m.Zone, m.Enabled, c.Caller.UserID, m.Next.Time); err != nil {
		return fmt.Errorf("save a report: %w", err)
	}
	return done(c)
}

func done(c *api.Call) error { return c.JSON(http.StatusOK, map[string]bool{"success": true}) }

func remove(c *api.Call) error {
	m, err := find(c)
	if err != nil {
		return err
	}
	if _, err := c.DB.Exec(c.Context(), `DELETE FROM report_mailings WHERE id = $1 AND tenant_id = $2`, m.ID, c.Caller.Tenant); err != nil {
		return fmt.Errorf("delete a report: %w", err)
	}
	return done(c)
}

// file answers with a report. format is "html" for a page, and a PDF is made
// when the server can.
func file(c *api.Call) error {
	if err := may(c, view); err != nil {
		return err
	}
	q := c.R.URL.Query()
	parts, err := known(strings.Split(q.Get("parts"), ","))
	if err != nil {
		return err
	}
	every := q.Get("period")
	if lengths[every] == 0 {
		return bad("The period is day, week or month")
	}
	in, err := zone(q.Get("zone"))
	if err != nil {
		in = time.UTC
	}
	ctx, stop := context.WithTimeout(c.Context(), longest)
	defer stop()
	inner := *c
	inner.R = c.R.WithContext(ctx)
	f, err := write(&inner, "Infrastructure report", parts, every, time.Now().In(in))
	if err != nil {
		return err
	}
	h := c.W.Header()
	h.Set("Content-Type", f.Type)
	h.Set("Content-Disposition", `attachment; filename="`+f.Name+`"`)
	h.Set("Content-Length", strconv.Itoa(len(f.Content)))
	h.Set("Cache-Control", "no-store")
	// A page is saved and never shown here, where it would be one of ours.
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "sandbox")
	_, _ = c.W.Write(f.Content) // the reader may be gone
	return nil
}
