package reports

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// sendNow sends a report at once. The one that is due later still goes out.
func sendNow(c *api.Call) error {
	m, err := find(c)
	if err != nil {
		return err
	}
	problem := send(c.Context(), c.Kit, m, time.Now())
	if err := keep(c.Context(), c.Kit, m.ID, problem); err != nil {
		return err
	}
	if problem != nil {
		return api.Refuse(http.StatusBadGateway, "The report was not sent: "+problem.Error())
	}
	return done(c)
}

// keep writes down how it went.
func keep(ctx context.Context, k *api.Kit, id string, problem error) error {
	text := ""
	if problem != nil {
		text = problem.Error()
	}
	if _, err := k.DB.Exec(context.WithoutCancel(ctx), `UPDATE report_mailings SET last_at = $2, last_error = $3 WHERE id = $1`, id, time.Now().UTC(), text); err != nil {
		return fmt.Errorf("write down how a report went: %w", err)
	}
	return nil
}

// sendDue sends every report whose time has come. take keeps the lease.
func sendDue(ctx context.Context, k *api.Kit, take func(context.Context) (bool, error), now time.Time) error {
	if mine, err := take(ctx); err != nil || !mine {
		return err
	}
	due, err := read(ctx, k, `WHERE m.enabled AND m.next_at <= $1 ORDER BY m.next_at, m.id`, now)
	if err != nil {
		return err
	}
	for _, m := range due {
		// Another report may have taken long.
		if mine, err := take(ctx); err != nil || !mine {
			return err
		}
		// The next time is set first: a report that is lost in a crash is better
		// than one that everybody gets twice.
		tag, err := k.DB.Exec(ctx, `UPDATE report_mailings SET next_at = $2 WHERE id = $1 AND next_at = $3 AND enabled`, m.ID, next(m, now), m.Next.Time)
		if err != nil {
			return fmt.Errorf("set the next time of a report: %w", err)
		}
		if tag.RowsAffected() == 0 {
			continue // somebody changed it just now
		}
		problem := send(ctx, k, m, now)
		if problem != nil {
			k.Log.Warn("a report was not sent", "report", m.ID, "error", problem)
		}
		if err := keep(ctx, k, m.ID, problem); err != nil {
			return err
		}
	}
	return nil
}

// send makes a report with the rights of its owner and mails it. The text of
// an error is fit for the list.
func send(ctx context.Context, k *api.Kit, m mailing, now time.Time) error {
	ctx, stop := context.WithTimeout(ctx, longest)
	defer stop()
	c, err := k.Acting(ctx, m.Owner, m.Tenant)
	if errors.Is(err, api.ErrNobody) {
		return errors.New("its owner is gone, disabled or no longer in this tenant. Save the report to become its owner")
	}
	if err != nil {
		k.Log.Error("cannot look up the owner of a report", "report", m.ID, "error", err)
		return errors.New("its owner cannot be looked up")
	}
	if err := may(c, manage); err != nil {
		return errors.New("its owner may no longer send reports. Save the report to become its owner")
	}
	in, err := zone(m.Zone)
	if err != nil {
		in = time.UTC
	}
	f, err := write(c, m.Name, m.Parts, m.Every, now.In(in))
	if err != nil {
		k.Log.Error("cannot make a report", "report", m.ID, "error", err)
		return errors.New("it cannot be made")
	}
	err = alerts.Mail(ctx, k, m.Recipients, m.Name, fmt.Sprintf("“%s” is attached. It covers the last %s, until %s.\n\nProxCenter sent this by itself.", m.Name, m.Every, now.In(in).Format("2006-01-02 15:04 MST")), f)
	if err != nil && m.Tenant != authz.DefaultTenant && !errors.Is(err, alerts.ErrNoMail) {
		k.Log.Warn("the mail server did not take a report", "report", m.ID, "error", err)
		return errors.New("the mail server did not take it") // its address is the provider's
	}
	return err
}
