package audit

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Filter picks rows of one tenant. Empty fields do not filter.
type Filter struct {
	Tenant                   string
	Limit, Offset            int    // a Limit of 0 means 100
	Category                 string // several are separated by commas
	Action, Status           string
	UserID                   string
	ResourceType, ResourceID string
	Start, End               string // dates as JavaScript reads them, both included
	Search                   string // part of the email, the resource name or the action
	// Loose is for people: Search takes small letters for capital ones, and also finds
	// a resource by its whole id or by the number of a machine.
	Loose bool
}

// Page is one page of rows, newest first, and the number of rows on all pages.
type Page struct {
	Data []Row `json:"data"`
	Meta struct {
		Total  int `json:"total"`
		Limit  int `json:"limit"`
		Offset int `json:"offset"`
	} `json:"meta"`
}

// List reads the log. The caller checks the permission and keeps Limit and
// Offset in bounds.
func (l *Log) List(ctx context.Context, f Filter) (Page, error) {
	var page Page
	if f.Limit == 0 {
		f.Limit = 100
	}
	page.Meta.Limit, page.Meta.Offset = f.Limit, f.Offset

	where, args := "tenant_id = $1", []any{f.Tenant}
	add := func(sql string, v any) {
		args = append(args, v)
		where += " AND " + fmt.Sprintf(sql, len(args))
	}
	for _, c := range []struct{ sql, value string }{
		{"category = ANY (string_to_array($%d, ','))", f.Category}, {"action = $%d", f.Action}, {"user_id = $%d", f.UserID},
		{"resource_type = $%d", f.ResourceType}, {"resource_id = $%d", f.ResourceID}, {"status = $%d", f.Status},
	} {
		if c.value != "" {
			add(c.sql, c.value)
		}
	}
	for _, c := range []struct{ sql, value string }{{"timestamp >= $%d", f.Start}, {"timestamp <= $%d", f.End}} {
		if c.value != "" {
			at, err := ParseDate(c.value)
			if err != nil {
				return page, err
			}
			add(c.sql, at)
		}
	}
	if f.Search != "" {
		// % and _ in the term stand for any text, and without Loose the case counts, both
		// as in Node.
		like, id := "LIKE", ""
		if f.Loose {
			args = append(args, f.Search)
			// The number of a machine is a part of some ids. No other part counts, because it
			// can be the name of a host.
			like, id = "ILIKE", fmt.Sprintf(" OR resource_id = $%[1]d OR $%[1]d ~ '^[0-9]+$' AND resource_id ~ ('[:/]' || $%[1]d || '(/|$)')", len(args))
		}
		add("(user_email "+like+" $%[1]d OR resource_name "+like+" $%[1]d OR action "+like+" $%[1]d"+id+")", "%"+f.Search+"%")
	}

	if err := l.db.QueryRow(ctx, "SELECT count(*) FROM audit_logs WHERE "+where, args...).Scan(&page.Meta.Total); err != nil {
		return page, fmt.Errorf("count the audit rows: %w", err)
	}
	rows, err := l.db.Query(ctx, fmt.Sprintf(`SELECT id, timestamp, user_id, user_email, action, category, resource_type, resource_id,
			resource_name, details::text, ip_address, user_agent, status, error_message, tenant_id, api_token_id
		FROM audit_logs WHERE %s ORDER BY timestamp DESC LIMIT $%d OFFSET $%d`, where, len(args)+1, len(args)+2),
		append(args, f.Limit, f.Offset)...)
	if err != nil {
		return page, fmt.Errorf("read the audit rows: %w", err)
	}
	page.Data, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Row, error) {
		var r Row
		err := row.Scan(&r.ID, &r.Time, &r.UserID, &r.Email, &r.Action, &r.Category, &r.ResourceType, &r.ResourceID,
			&r.ResourceName, &r.Details, &r.IP, &r.UserAgent, &r.Status, &r.Error, &r.Tenant, &r.TokenID)
		if r.Details != nil {
			// PostgreSQL writes JSON with spaces, and its numbers in full.
			if v, ok := parse([]byte(*r.Details)); ok && v != nil {
				*r.Details = stringify(v, false)
			} else {
				r.Details = nil
			}
		}
		return r, err
	})
	if err != nil {
		return page, fmt.Errorf("read the audit rows: %w", err)
	}
	return page, l.nameTokens(ctx, page.Data)
}

// nameTokens adds the names of the tokens and service accounts. A deleted one
// has none. The tokens are not limited to the tenant, because the refusal of
// another tenant's token is in the default tenant.
func (l *Log) nameTokens(ctx context.Context, rows []Row) error {
	var tokenIDs, accountIDs []string
	for _, r := range rows {
		if r.TokenID == nil || *r.TokenID == "" {
			continue
		}
		tokenIDs = append(tokenIDs, *r.TokenID)
		if r.UserID != nil && r.Email != nil && strings.HasSuffix(strings.ToLower(*r.Email), "@service-account.invalid") {
			accountIDs = append(accountIDs, *r.UserID)
		}
	}
	type named struct{ name, prefix *string }
	find := func(sql string, ids []string) (map[string]named, error) {
		found := map[string]named{}
		if len(ids) == 0 {
			return found, nil
		}
		result, err := l.db.Query(ctx, sql, ids)
		if err != nil {
			return nil, fmt.Errorf("name the actors of audit rows: %w", err)
		}
		var id string
		var n named
		_, err = pgx.ForEachRow(result, []any{&id, &n.name, &n.prefix}, func() error {
			found[id] = n
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("name the actors of audit rows: %w", err)
		}
		return found, nil
	}
	tokens, err := find(`SELECT id, nullif(name, ''), nullif(token_prefix, '') FROM api_tokens WHERE id = ANY($1)`, tokenIDs)
	if err != nil {
		return err
	}
	accounts, err := find(`SELECT id, nullif(name, ''), NULL::text FROM users WHERE id = ANY($1) AND service_account`, accountIDs)
	if err != nil {
		return err
	}
	for i := range rows {
		r := &rows[i]
		if r.TokenID != nil {
			t := tokens[*r.TokenID]
			r.TokenName, r.TokenPrefix = t.name, t.prefix
		}
		if r.UserID != nil {
			r.ServiceAccount = accounts[*r.UserID].name
		}
	}
	return nil
}

// ParseDate reads the ISO forms that JavaScript's Date reads: a date alone is
// UTC, and a time without a zone is local.
func ParseDate(s string) (time.Time, error) {
	for _, layout := range []string{
		time.RFC3339, "2006-01-02T15:04Z07:00", "2006-01-02", "2006-01", "2006", "2006-01-02T15:04:05", "2006-01-02T15:04",
	} {
		zone := time.UTC
		if strings.HasSuffix(layout, "15:04:05") || strings.HasSuffix(layout, "15:04") {
			zone = time.Local
		}
		if at, err := time.ParseInLocation(layout, s, zone); err == nil {
			return at.UTC().Truncate(time.Millisecond), nil
		}
	}
	return time.Time{}, fmt.Errorf("%q is not a date", s)
}

// Initiator is who started a Proxmox task.
type Initiator struct {
	Email   *string
	TokenID *string
}

// InitiatorFilter limits whose rows Initiators reads.
type InitiatorFilter struct {
	// Tenant limits the search to one tenant. An empty one finds nothing, so a
	// failed tenant lookup does not show the rows of others.
	Tenant string
	// AllTenants reads every tenant, whatever Tenant is. Only for the provider.
	AllTenants bool
	// Since is when the oldest task started.
	Since time.Time
	// Only limits the search to the rows of one user or token, for a caller
	// without the right to read the log. An actor with neither finds nothing.
	Only *Actor
}

// Initiators tells which user or token started each task, by its UPID. Proxmox
// itself only knows the account of the connection. A task without a known
// initiator is left out.
func (l *Log) Initiators(ctx context.Context, upids []string, f InitiatorFilter) (map[string]Initiator, error) {
	found := map[string]Initiator{}
	if len(upids) == 0 || f.Only != nil && f.Only.UserID == "" && f.Only.TokenID == "" {
		return found, nil
	}
	sql, args := `SELECT details->>'upid', user_email, api_token_id FROM audit_logs
		WHERE timestamp >= $1 AND details->>'upid' = ANY($2) AND details->>'upid' <> '' AND jsonb_typeof(details->'upid') = 'string'
		AND (user_id <> '' OR user_email <> '' OR api_token_id <> '')`, []any{f.Since.UTC(), upids}
	if !f.AllTenants {
		args = append(args, f.Tenant)
		sql += fmt.Sprintf(" AND tenant_id = $%d", len(args))
	}
	if f.Only != nil {
		args = append(args, f.Only.UserID, f.Only.TokenID)
		sql += fmt.Sprintf(" AND (user_id = nullif($%d, '') OR api_token_id = nullif($%d, ''))", len(args)-1, len(args))
	}
	rows, err := l.db.Query(ctx, sql+" ORDER BY timestamp", args...)
	if err != nil {
		return nil, fmt.Errorf("find who started the tasks: %w", err)
	}
	var upid string
	var by Initiator
	_, err = pgx.ForEachRow(rows, []any{&upid, &by.Email, &by.TokenID}, func() error {
		if _, seen := found[upid]; !seen {
			found[upid] = by // the first row wins
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("find who started the tasks: %w", err)
	}
	return found, nil
}
