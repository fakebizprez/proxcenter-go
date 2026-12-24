package migrations

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// Network says where the machines of a source network are connected.
type Network struct {
	Source string `json:"source"`
	Bridge string `json:"bridge"`
	Tag    int    `json:"vlanTag,omitempty"`
}

const mostNetworks = 256

// A name of a bridge or VNet becomes part of commands on the node.
var targetBridge = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,31}$`)

// within reads a whole number between two bounds, from a number or a text.
func within(v any, least, most int) (int, bool) {
	if s, text := v.(string); text && strings.TrimSpace(s) == "" {
		return 0, false
	}
	if _, truth := v.(bool); truth {
		return 0, false
	}
	n, ok := loose.Numeric(v)
	return int(n), ok && n == math.Trunc(n) && n >= float64(least) && n <= float64(most)
}

// quoted writes a text as JSON.stringify does.
func quoted(s string) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(s) // a text can always be written
	return strings.TrimSpace(b.String())
}

// networksOf reads a table of networks.
func networksOf(v any) ([]Network, error) {
	if v == nil {
		return []Network{}, nil
	}
	rows, ok := v.([]any)
	if !ok {
		return nil, errors.New("networkMap must be an array")
	}
	if len(rows) > mostNetworks {
		return nil, fmt.Errorf("networkMap cannot hold more than %d entries", mostNetworks)
	}
	out, seen := []Network{}, map[string]bool{}
	for _, row := range rows {
		if list, _ := row.([]any); list != nil {
			row = object{} // JavaScript takes a list for an object
		}
		o, ok := row.(object)
		if !ok {
			return nil, errors.New("networkMap entries must be objects")
		}
		source, _ := o["source"].(string)
		if source = strings.TrimSpace(source); source == "" || len(utf16.Encode([]rune(source))) > 256 {
			return nil, errors.New("networkMap[].source must be a network name of 1 to 256 characters")
		}
		if seen[source] {
			return nil, fmt.Errorf("networkMap lists %s twice", quoted(source))
		}
		seen[source] = true
		bridge, _ := o["bridge"].(string)
		if bridge = strings.TrimSpace(bridge); !targetBridge.MatchString(bridge) {
			return nil, fmt.Errorf("networkMap bridge for %s must be a bridge or VNet name", quoted(source))
		}
		n := Network{Source: source, Bridge: bridge}
		if tag := o["vlanTag"]; tag != nil && tag != "" {
			if n.Tag, ok = within(tag, 1, 4094); !ok {
				return nil, fmt.Errorf("networkMap VLAN tag for %s must be an integer between 1 and 4094", quoted(source))
			}
		}
		out = append(out, n)
	}
	return out, nil
}

var connectionForm = regexp.MustCompile(`^[a-z0-9]{8,40}$`)

// pair is a source and a target, whose networks are saved together.
type pair struct{ source, target string }

func pairOf(source, target string) (pair, error) {
	if !connectionForm.MatchString(source) || !connectionForm.MatchString(target) {
		return pair{}, bad("sourceConnectionId and targetConnectionId are required")
	}
	return pair{source, target}, nil
}

func (p pair) key() string { return "migration.networkMap:" + p.source + ":" + p.target }

// may refuses a caller who may not migrate between the two.
func (p pair) may(c *api.Call) error {
	if err := c.Can(permission, authz.Connection(p.source)); err != nil {
		return err
	}
	return c.Can(permission, authz.Connection(p.target))
}

// networks shows the table saved for a source and a target.
func networks(c *api.Call) error {
	if _, err := may(c); err != nil {
		return err
	}
	q := c.R.URL.Query()
	p, err := pairOf(q.Get("sourceConnectionId"), q.Get("targetConnectionId"))
	if err != nil {
		return err
	}
	if err := p.may(c); err != nil {
		return err
	}
	var saved any
	err = c.DB.QueryRow(c.Context(), `SELECT value FROM settings WHERE key = $1 AND tenant_id = $2`, p.key(), c.Caller.Tenant).Scan(&saved)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	table, err := networksOf(saved)
	if err != nil {
		table = []Network{} // written by an older version
	}
	return ok(c, object{"networkMap": table})
}

// saveNetworks keeps a table for a source and a target. An empty one removes it.
func saveNetworks(c *api.Call) error {
	if _, err := may(c); err != nil {
		return err
	}
	body, err := input(c)
	if err != nil {
		return err
	}
	p, err := pairOf(body.String("sourceConnectionId"), body.String("targetConnectionId"))
	if err != nil {
		return err
	}
	table, err := networksOf(body["networkMap"])
	if err != nil {
		return bad(err.Error())
	}
	var found int
	if err := c.DB.QueryRow(c.Context(), `SELECT count(*) FROM "Connection" WHERE tenant_id = $1 AND (id = $2 AND type = 'vmware' OR id = $3 AND type = 'pve')`, c.Caller.Tenant, p.source, p.target).Scan(&found); err != nil {
		return err
	}
	if found != 2 {
		return api.Refuse(http.StatusNotFound, "Source VMware connection or target Proxmox connection not found")
	}
	if err := p.may(c); err != nil {
		return err
	}
	if len(table) == 0 {
		_, err = c.DB.Exec(c.Context(), `DELETE FROM settings WHERE key = $1 AND tenant_id = $2`, p.key(), c.Caller.Tenant)
	} else {
		_, err = c.DB.Exec(c.Context(), `INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ($1, $2, $3, now() AT TIME ZONE 'UTC')
			ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, p.key(), c.Caller.Tenant, table)
	}
	if err != nil {
		return err
	}
	return ok(c, object{"networkMap": table})
}
