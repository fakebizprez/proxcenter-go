package upkeep

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/configbackup"
	"github.com/fakebizprez/proxcenter-go/backend/secret"
)

// place is a column that may hold sealed secrets, alone or inside a text.
type place struct {
	table, column, kind string
	// clear marks a column from before its secrets were sealed. What is still in
	// the clear there gets sealed.
	clear bool
	// whole says that the column has one sealed value and nothing else. Then the ones under
	// the active key need not be read, which matters where they are many and long.
	whole bool
}

// more are the places outside the tables of a backup, and those with secrets in
// the clear.
var more = []place{
	{table: "tls_acme_accounts", column: "key_encrypted"},
	{table: "kubernetes_clusters", column: "credential_enc"},
	{table: "k8s_metrics_sources", column: "token_enc"},
	{table: "k8s_csi_identities", column: "token_enc"},
	{table: "container_registries", column: "secret_enc"},
	{table: "backup_targets", column: "secret_key_enc"},
	{table: "k8s_runs", column: "secret_enc"},
	{table: "k8s_builds", column: "secret_enc"},
	{table: "once_requests", column: "answer_enc", whole: true},
	{table: "sessions", column: "id_token", clear: true},
	{table: "vdc_pbs_namespaces", column: "pbs_token_secret", clear: true},
}

const (
	underAppSecret = "legacy"
	unreadable     = "unreadable"
	atOnce         = 200
)

// mover moves stored secrets to the active data key, a few at a time. It keeps
// no state in the database: each value that is not under the active key is one
// that is left. When none is left under an old key, that key can retire.
//
// Intended differences from Node: the columns of a row change together, and
// secrets of vDC backups that are still in the clear are sealed here instead of
// once at the start.
type mover struct {
	kit    *api.Kit
	active string
	idle   int
}

// tick runs a pass each minute while there is something to do, and otherwise
// every tenth.
func (m *mover) tick(ctx context.Context) error {
	if m.kit.Keys.Err() != nil {
		return nil
	}
	if active := m.kit.Keys.Keyring().Active(); active != m.active {
		m.active, m.idle = active, 0
	}
	if m.idle%10 != 0 {
		m.idle++
		return nil
	}
	moved, left, err := m.pass(ctx, atOnce)
	if err != nil {
		return err
	}
	open := 0
	for kid, n := range left {
		if kid != unreadable {
			open += n
		}
	}
	if moved > 0 {
		m.kit.Log.Info("moved secrets to the active key", "moved", moved, "left", open)
	}
	if m.idle++; moved > 0 || open > 0 {
		m.idle = 0
	}
	return nil
}

// pass moves up to most values and stores how many are left under each key.
func (m *mover) pass(ctx context.Context, most int) (moved int, left map[string]int, err error) {
	ring := m.kit.Keys.Keyring()
	if ring.Active() == "" {
		return 0, nil, nil
	}
	left = map[string]int{underAppSecret: 0, unreadable: 0}
	for _, kid := range ring.KIDs() {
		if kid != ring.Active() {
			left[kid] = 0
		}
	}
	places, err := m.places(ctx)
	if err != nil {
		return 0, nil, fmt.Errorf("look for the columns with secrets: %w", err)
	}
	r := &resealer{ring: ring, budget: most, left: left}
	for _, columns := range places {
		if err := m.table(ctx, r, columns); err != nil {
			return r.moved, left, fmt.Errorf("move the secrets of %s: %w", columns[0].table, err)
		}
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	err = pgx.BeginFunc(ctx, m.kit.DB, func(tx pgx.Tx) error {
		for kid, n := range left {
			if _, err := tx.Exec(ctx, `INSERT INTO encryption_key_usage (side, kid, remaining, checked_at) VALUES ('frontend', $1, $2, $3)
				ON CONFLICT (side, kid) DO UPDATE SET remaining = excluded.remaining, checked_at = excluded.checked_at`, kid, n, now); err != nil {
				return err
			}
		}
		return nil
	})
	return r.moved, left, err
}

// places returns the columns to look at, by table.
func (m *mover) places(ctx context.Context) ([][]place, error) {
	tables := configbackup.Tables()
	for _, p := range more {
		if !slices.Contains(tables, p.table) {
			tables = append(tables, p.table)
		}
	}
	rows, err := m.kit.DB.Query(ctx, `SELECT table_name::text, column_name::text, CASE data_type WHEN 'character varying' THEN 'text' ELSE data_type::text END FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = ANY($1) AND data_type IN ('text', 'character varying', 'json', 'jsonb') ORDER BY ordinal_position`, tables)
	if err != nil {
		return nil, err
	}
	found := map[string][]place{}
	var p place
	if _, err := pgx.ForEachRow(rows, []any{&p.table, &p.column, &p.kind}, func() error {
		i := slices.IndexFunc(more, func(o place) bool { return o.table == p.table && o.column == p.column })
		if i < 0 && !slices.Contains(configbackup.Tables(), p.table) {
			return nil
		}
		p.clear = i >= 0 && more[i].clear
		found[p.table] = append(found[p.table], p)
		return nil
	}); err != nil {
		return nil, err
	}
	var out [][]place
	for _, t := range tables {
		if found[t] != nil {
			out = append(out, found[t])
		}
	}
	return out, nil
}

func quote(name string) string { return pgx.Identifier{name}.Sanitize() }

// table moves the secrets of one table. A row that changed meanwhile keeps what
// it has now, and its values count as left.
func (m *mover) table(ctx context.Context, r *resealer, columns []place) error {
	const candidate = `[A-Za-z0-9+/]{16}\.[A-Za-z0-9+/]{22}==\.`
	var selected, where []string
	for _, c := range columns {
		name := quote(c.column) + "::text"
		selected = append(selected, name)
		if c.clear || c.whole {
			where = append(where, name+" <> '' AND "+name+" NOT LIKE 'v2:"+r.ring.Active()+":%'")
		} else {
			where = append(where, name+" ~ '"+candidate+"'")
		}
	}
	table := quote(columns[0].table)
	return pgx.BeginFunc(ctx, m.kit.DB, func(tx pgx.Tx) error {
		type row struct {
			at     string
			values []*string
		}
		rows, err := tx.Query(ctx, `SELECT ctid::text, ARRAY[`+strings.Join(selected, ", ")+`] FROM `+table+` WHERE `+strings.Join(where, " OR "))
		if err != nil {
			return err
		}
		found, err := pgx.CollectRows(rows, func(from pgx.CollectableRow) (w row, err error) {
			err = from.Scan(&w.at, &w.values)
			return w, err
		})
		if err != nil {
			return err
		}
		for _, w := range found {
			var from []string // the keys of the values that move
			var set, same []string
			args := []any{w.at}
			for i, c := range columns {
				if w.values[i] == nil {
					continue
				}
				next, moving := r.reseal(*w.values[i], c)
				if moving == nil {
					continue
				}
				from = append(from, moving...)
				args = append(args, next, *w.values[i])
				set = append(set, fmt.Sprintf("%s = $%d::text::%s", quote(c.column), len(args)-1, c.kind))
				same = append(same, fmt.Sprintf("%s::text = $%d", quote(c.column), len(args)))
			}
			if from == nil {
				continue
			}
			tag, err := tx.Exec(ctx, `UPDATE `+table+` SET `+strings.Join(set, ", ")+` WHERE ctid = $1::text::tid AND `+strings.Join(same, " AND "), args...)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				r.moved += len(from)
				continue
			}
			for _, kid := range from {
				r.left[kid]++
			}
		}
		return nil
	})
}

// resealer seals values again under the active key while its budget lasts.
type resealer struct {
	ring          *secret.Keyring
	budget, moved int
	left          map[string]int
}

// reseal returns a text with its secrets under the active key, and the keys
// they were under. It is nil when none moves. A value that no key opens is
// counted and stays as it is.
func (r *resealer) reseal(text string, at place) (next string, from []string) {
	if at.clear && text != "" && !secret.IsSealed(text) {
		if r.budget > 0 {
			if sealed, err := r.ring.Encrypt(text); err == nil {
				r.budget--
				return sealed, []string{underAppSecret}
			}
		}
		r.left[underAppSecret]++
		return text, nil
	}
	next = configbackup.SealedValue.ReplaceAllStringFunc(text, func(value string) string {
		kid := secret.KeyID(value)
		switch kid {
		case r.ring.Active():
			return value
		case "":
			kid = underAppSecret
		}
		plain, err := r.ring.Decrypt(value)
		if err != nil {
			r.left[unreadable]++
			return value
		}
		if r.budget > 0 {
			if sealed, err := r.ring.Encrypt(plain); err == nil {
				r.budget--
				from = append(from, kid)
				return sealed
			}
		}
		r.left[kid]++
		return value
	})
	return next, from
}
