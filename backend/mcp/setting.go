package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/serviceaccounts"
)

// setting is what agents may do with a token.
type setting struct {
	Changes bool   `json:"changes"`
	Ask     string `json:"ask"` // which changes ask first
}

const (
	askDangerous = "dangerous"
	askEvery     = "every"
)

// asksWith reports whether a tool asks first under a setting.
func (t *tool) asksWith(s setting) bool { return t.asks != nil || !t.reads() && s.Ask == askEvery }

// settingOf reads the setting of a token. An error is not the same as "off", so
// that nobody takes one for the other.
func settingOf(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, token string) (setting, error) {
	s := setting{Ask: askDangerous}
	err := db.QueryRow(ctx, `SELECT changes, ask FROM api_token_mcp WHERE token_id = $1`, token).Scan(&s.Changes, &s.Ask)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return s, fmt.Errorf("read what agents may do with a token: %w", err)
	}
	return s, nil
}

// registerSetting adds the routes of the setting. They take a signed-in person
// only, so no token can open anything for itself.
func (s *server) registerSetting() {
	s.Path("/api/v1/settings/api-tokens/{id}/mcp", map[string]api.Route{
		"GET": {Do: s.showSetting},
		"PUT": {Do: s.changeSetting, Audit: &audit.Route{Category: "api_tokens", ResourceType: "api_token", ResourceParam: "id", Action: "apitoken.mcp"}},
	})
}

type shownTool struct {
	Name    string `json:"name"`
	About   string `json:"about"`
	Changes bool   `json:"changes"`
	Asks    bool   `json:"asks"`
}

func (s *server) showSetting(c *api.Call) error {
	token, err := serviceaccounts.Managed(c)
	if err != nil {
		return err
	}
	now, err := settingOf(c.Context(), c.DB, token.ID)
	if err != nil {
		return err
	}
	return s.show(c, token, now)
}

// show answers with the setting and the tools the token opens. Those that change
// something are among them while the switch is off, so that a person sees what
// it would open.
func (s *server) show(c *api.Call, token apitoken.Token, now setting) error {
	opens, err := s.opens(c.Context(), token.Principal(), tools)
	if err != nil {
		return err
	}
	shown := []shownTool{}
	for _, t := range tools {
		if opens[t.name] {
			shown = append(shown, shownTool{t.name, t.about, !t.reads(), t.asksWith(now)})
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"data": struct {
		setting
		Tools []shownTool `json:"tools"`
	}{now, shown}})
}

func (s *server) changeSetting(c *api.Call) error {
	token, err := serviceaccounts.Managed(c)
	if err != nil {
		return err
	}
	var in struct {
		Changes *bool
		Ask     string
	}
	d := json.NewDecoder(c.R.Body)
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.More() || in.Changes == nil || !slices.Contains([]string{askDangerous, askEvery}, in.Ask) {
		return api.Refuse(http.StatusBadRequest, `Send {"changes": true or false, "ask": "dangerous" or "every"}`)
	}
	next := setting{*in.Changes, in.Ask}
	if next.Changes {
		if err := serviceaccounts.CouldMake(c, token); err != nil {
			return err
		}
	}
	err = c.Tx(func(tx pgx.Tx) error {
		// Two changes at once must each say what was there before.
		if err := tx.QueryRow(c.Context(), `SELECT id FROM api_tokens WHERE id = $1 FOR UPDATE`, token.ID).Scan(new(string)); errors.Is(err, pgx.ErrNoRows) {
			return api.Refuse(http.StatusNotFound, "API token not found")
		} else if err != nil {
			return err
		}
		before, err := settingOf(c.Context(), tx, token.ID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(c.Context(), `INSERT INTO api_token_mcp (token_id, changes, ask) VALUES ($1, $2, $3)
			ON CONFLICT (token_id) DO UPDATE SET changes = excluded.changes, ask = excluded.ask`, token.ID, next.Changes, next.Ask); err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: "apitoken.mcp", Category: "api_tokens", ResourceType: "api_token", ResourceID: token.ID, ResourceName: token.Name,
			Details: map[string]any{"before": before, "after": next}})
		return err
	})
	if err != nil {
		return err
	}
	return s.show(c, token, next)
}

// opens returns those of some tools whose routes a token opens, whatever its setting.
func (s *server) opens(ctx context.Context, p principal.Principal, some []*tool) (map[string]bool, error) {
	var entries []string
	for _, t := range some {
		entries = append(entries, t.entry)
		if t.asks != nil && t.asks.look != "" {
			entries = append(entries, t.asks.look)
		}
	}
	open, err := s.Tokens.Opens(ctx, p, entries)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, t := range some {
		out[t.name] = open[t.entry] && (t.asks == nil || t.asks.look == "" || open[t.asks.look]) && (!t.keyed() || s.keyed()[t.entry])
	}
	return out, nil
}

// offered returns those of some tools that a token can use now.
func (s *server) offered(ctx context.Context, v *visit, some []*tool) (map[string]bool, error) {
	out, err := s.opens(ctx, v.caller, some)
	if err != nil {
		return nil, err
	}
	if v.setting, err = settingOf(ctx, s.DB, v.caller.TokenID); err != nil {
		return nil, err
	}
	for _, t := range some {
		out[t.name] = out[t.name] && (t.reads() || v.setting.Changes)
	}
	return out, nil
}

// takeKeys finds the entries whose routes know the key of docs/safe-retries.md. A tool
// that makes something is not there without it, because the same call sent twice would make
// two.
func (s *server) takeKeys() map[string]bool {
	out := map[string]bool{}
	for _, route := range s.OnceRoutes() {
		method, path, _ := strings.Cut(route, " ")
		for _, entry := range apitoken.Entries(method, path) {
			out[entry] = true
		}
	}
	return out
}
