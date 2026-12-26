package configbackup

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
)

// Rows travel as the JSON of PostgreSQL, so nothing here knows a column. One
// that a file lacks gets its default, and one this installation lacks is left
// out.

func quote(name string) string { return pgx.Identifier{name}.Sanitize() }

func existing(ctx context.Context, db authz.Querier) (map[string]bool, error) {
	rows, _ := db.Query(ctx, `SELECT table_name::text FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'`)
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	out := map[string]bool{}
	for _, name := range names {
		out[name] = true
	}
	return out, err
}

func lastMigration(ctx context.Context, db authz.Querier, present map[string]bool) (*string, error) {
	var name string
	if present["schema_migrations"] {
		err := db.QueryRow(ctx, `SELECT name FROM schema_migrations ORDER BY name DESC LIMIT 1`).Scan(&name)
		return &name, err
	}
	if !present["_prisma_migrations"] {
		return nil, nil
	}
	err := db.QueryRow(ctx, `SELECT migration_name FROM _prisma_migrations WHERE finished_at IS NOT NULL AND rolled_back_at IS NULL ORDER BY migration_name DESC LIMIT 1`).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &name, err
}

type dumped struct {
	migration     *string
	tables        map[string]any
	rows, secrets int
}

// dump reads the configuration at one moment.
func dump(ctx context.Context, k *api.Kit) (d dumped, err error) {
	d.tables = map[string]any{}
	err = pgx.BeginTxFunc(ctx, k.DB, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		present, err := existing(ctx, tx)
		if err != nil {
			return err
		}
		for _, t := range tables() {
			if !present[t.name] {
				continue
			}
			where := ""
			if t.exported != "" {
				where = " WHERE " + t.exported
			}
			found, _ := tx.Query(ctx, `SELECT row_to_json(t)::text FROM `+quote(t.name)+` t`+where)
			rows, err := pgx.CollectRows(found, func(row pgx.CollectableRow) (any, error) {
				var text string
				if err := row.Scan(&text); err != nil {
					return nil, err
				}
				var v any
				decoder := json.NewDecoder(strings.NewReader(text))
				decoder.UseNumber()
				return v, decoder.Decode(&v)
			})
			if err != nil {
				return err
			}
			d.tables[t.name] = rows
			d.rows += len(rows)
		}
		d.migration, err = lastMigration(ctx, tx, present)
		return err
	})
	if err == nil {
		_, d.secrets = openSecrets(d.tables, k.Keys.Decrypt)
	}
	return d, err
}

type foreignKey struct {
	Child, Parent               string
	ChildColumns, ParentColumns []string
}

type column struct {
	Table, Name string
	Serial      bool
}

// replacement puts the tables of a file in the place of what is there. A table
// the file does not have keeps its rows.
type replacement struct {
	tx      pgx.Tx
	present map[string]bool
	file    map[string]any

	order   []string // the replaced tables, parents first
	columns map[string][]column
	rows    int
}

// dependent is a table outside the file whose rows go with the deleted ones,
// such as sessions with users. They are set aside, and come back if what they
// point at does. So do the rows that stay beside those of the file.
type dependent struct {
	table, copy string
	checks      []string
}

func (r *replacement) exec(ctx context.Context, sql string, args ...any) error {
	_, err := r.tx.Exec(ctx, sql, args...)
	return err
}

func (r *replacement) run(ctx context.Context) error {
	rows, _ := r.tx.Query(ctx, `SELECT table_name::text, column_name::text, coalesce(column_default LIKE 'nextval(%' OR is_identity = 'YES', false) FROM information_schema.columns
		WHERE table_schema = current_schema() AND is_generated = 'NEVER' ORDER BY table_name, ordinal_position`)
	columns, err := pgx.CollectRows(rows, pgx.RowToStructByPos[column])
	if err != nil {
		return err
	}
	r.columns = map[string][]column{}
	for _, c := range columns {
		r.columns[c.Table] = append(r.columns[c.Table], c)
	}
	rows, _ = r.tx.Query(ctx, `SELECT c.relname::text, k.conname::text FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE k.contype = 'p' AND n.nspname = current_schema()`)
	keys, name, key := map[string]string{}, "", ""
	if _, err := pgx.ForEachRow(rows, []any{&name, &key}, func() error { keys[name] = key; return nil }); err != nil {
		return err
	}
	rows, _ = r.tx.Query(ctx, `SELECT c1.relname::text, c2.relname::text,
			ARRAY(SELECT a.attname FROM unnest(k.conkey) WITH ORDINALITY u (n, i) JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = u.n ORDER BY u.i)::text[],
			ARRAY(SELECT a.attname FROM unnest(k.confkey) WITH ORDINALITY u (n, i) JOIN pg_attribute a ON a.attrelid = k.confrelid AND a.attnum = u.n ORDER BY u.i)::text[]
		FROM pg_constraint k JOIN pg_class c1 ON c1.oid = k.conrelid JOIN pg_class c2 ON c2.oid = k.confrelid JOIN pg_namespace n ON n.oid = c1.relnamespace
		WHERE k.contype = 'f' AND n.nspname = current_schema() ORDER BY c1.relname, k.conname`)
	links, err := pgx.CollectRows(rows, pgx.RowToStructByPos[foreignKey])
	if err != nil {
		return err
	}

	var names []string
	specs, parents := map[string]table{}, map[string][]string{}
	for _, t := range tables() {
		specs[t.name], parents[t.name] = t, slices.Clone(t.after)
		if _, inFile := r.file[t.name]; inFile && r.present[t.name] {
			names = append(names, t.name)
		}
	}
	for _, l := range links {
		parents[l.Child] = append(parents[l.Child], l.Parent)
	}
	if r.order = ordered(names, parents); len(r.order) == 0 {
		return nil
	}
	aside, err := r.setAside(ctx, links, parents, specs)
	if err != nil {
		return err
	}
	for _, name := range slices.Backward(r.order) {
		where := []string{"true"}
		if t := specs[name]; t.exported != "" {
			where = append(where, t.exported)
		}
		if t := specs[name]; t.kept != "" {
			where = append(where, "NOT ("+t.kept+")")
		}
		if err := r.exec(ctx, `DELETE FROM `+quote(name)+` WHERE `+strings.Join(where, " AND ")); err != nil {
			return err
		}
	}
	for _, name := range r.order {
		if err := r.fill(ctx, specs[name], keys[name]); err != nil {
			return err
		}
	}
	for _, d := range aside {
		if beside := specs[d.table].beside; beside != "" && slices.Contains(r.order, d.table) {
			if err := r.exec(ctx, `DELETE FROM `+quote(d.copy)+` k WHERE NOT (`+beside+`)`); err != nil {
				return err
			}
		}
	}
	for _, d := range aside {
		var names []string
		for _, c := range r.columns[d.table] {
			names = append(names, quote(c.Name))
		}
		if err := r.exec(ctx, `INSERT INTO `+quote(d.table)+` (`+strings.Join(names, ", ")+`) OVERRIDING SYSTEM VALUE SELECT k.`+strings.Join(names, ", k.")+` FROM `+quote(d.copy)+` k WHERE `+strings.Join(d.checks, " AND ")+` ON CONFLICT DO NOTHING`); err != nil {
			return err
		}
	}
	// The roles of the program are those of this version, not of the file: one
	// that is older, or from Node, lacks the permissions that came since.
	if slices.Contains(r.order, "rbac_roles") || slices.Contains(r.order, "rbac_role_permissions") {
		if err := seed.Roles(ctx, r.tx); err != nil {
			return err
		}
	}
	if err := r.pause(ctx); err != nil {
		return err
	}
	if err := r.pauseWalls(ctx); err != nil {
		return err
	}
	if err := r.pauseBalancers(ctx); err != nil {
		return err
	}
	return r.checkAdmins(ctx)
}

// setAside locks all tables that change and copies the dependent ones, parents first.
func (r *replacement) setAside(ctx context.Context, links []foreignKey, parents map[string][]string, specs map[string]table) (out []dependent, err error) {
	// What hangs only on a dependent table goes with it as well.
	going := slices.Clone(r.order)
	for i := 0; i < len(going); i++ {
		for _, l := range links {
			if l.Parent == going[i] && r.present[l.Child] && !slices.Contains(going, l.Child) {
				going = append(going, l.Child)
			}
		}
	}
	locked := []string{}
	for _, name := range going {
		locked = append(locked, quote(name))
	}
	aside := slices.DeleteFunc(slices.Clone(going), func(name string) bool { return slices.Contains(r.order, name) && specs[name].beside == "" })
	for i, name := range ordered(aside, parents) {
		d := dependent{table: name, copy: "_pcx_keep_" + strconv.Itoa(i), checks: []string{"true"}}
		for _, l := range links {
			if l.Child != name || l.Parent == name || !slices.Contains(going, l.Parent) {
				continue
			}
			var empty, match []string
			for n, c := range l.ChildColumns {
				empty = append(empty, "k."+quote(c)+" IS NULL")
				match = append(match, "p."+quote(l.ParentColumns[n])+" = k."+quote(c))
			}
			d.checks = append(d.checks, "("+strings.Join(empty, " OR ")+" OR EXISTS (SELECT 1 FROM "+quote(l.Parent)+" p WHERE "+strings.Join(match, " AND ")+"))")
		}
		out = append(out, d)
	}
	slices.Sort(locked) // two restores ask in the same order
	if err := r.exec(ctx, `LOCK TABLE `+strings.Join(locked, ", ")+` IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return nil, err
	}
	for _, d := range out {
		if err := r.exec(ctx, `CREATE TEMP TABLE `+quote(d.copy)+` ON COMMIT DROP AS SELECT * FROM `+quote(d.table)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// fill inserts the rows of a table. Only a row that was kept can be there
// already, and it takes the values of the file.
func (r *replacement) fill(ctx context.Context, t table, key string) error {
	rows, _ := r.file[t.name].([]any)
	var names, set []string
	var serial []column
	for _, c := range r.columns[t.name] {
		if c.Serial {
			serial = append(serial, c)
		}
		if slices.ContainsFunc(rows, func(row any) bool { _, has := row.(map[string]any)[c.Name]; return has }) {
			names = append(names, quote(c.Name))
			set = append(set, quote(c.Name)+" = EXCLUDED."+quote(c.Name))
		}
	}
	if len(names) > 0 {
		into, list := quote(t.name), strings.Join(names, ", ")
		sql := `INSERT INTO ` + into + ` (` + list + `) OVERRIDING SYSTEM VALUE SELECT ` + list + ` FROM json_populate_recordset(NULL::` + into + `, $1::text::json) AS r`
		if t.imported != "" {
			sql += " WHERE " + t.imported
		}
		if key != "" {
			sql += ` ON CONFLICT ON CONSTRAINT ` + quote(key) + ` DO UPDATE SET ` + strings.Join(set, ", ")
		}
		const atOnce = 500
		for chunk := range slices.Chunk(rows, atOnce) {
			text, err := encode(chunk)
			if err != nil {
				return err
			}
			done, err := r.tx.Exec(ctx, sql, text)
			if err != nil {
				return err
			}
			r.rows += int(done.RowsAffected())
		}
	}
	for _, c := range serial {
		if err := r.exec(ctx, `SELECT setval(pg_get_serial_sequence($1, $2), coalesce((SELECT max(`+quote(c.Name)+`) FROM `+quote(t.name)+`), 0) + 1, false)`, quote(t.name), c.Name); err != nil {
			return err
		}
	}
	return nil
}

// pause keeps restored jobs from starting full copies on their own, or from deleting
// anything, restored pools from giving out addresses, and restored DNS servers from being
// written to.
func (r *replacement) pause(ctx context.Context) error {
	for name, sql := range map[string]string{
		"replication_plans": `UPDATE replication_plans SET enabled = false, leaving = false, next_at = NULL`,
		// A copy that this database does not know counts as none.
		"replication_guests": `UPDATE replication_guests g SET state = CASE WHEN state = 'leaving' THEN 'copying' ELSE state END, copy_id = (SELECT id FROM replication_runs r WHERE r.id = g.copy_id)`,
		"drill_plans":        `UPDATE drill_plans SET enabled = false, next_at = NULL`,
		// Addresses may have been given out since. The next look at the clusters finds them.
		"public_ip_pools": `UPDATE public_ip_pools SET looked_at = NULL`,
		"dns_servers":     `UPDATE dns_servers SET paused = true`,
	} {
		if slices.Contains(r.order, name) {
			if err := r.exec(ctx, sql); err != nil {
				return err
			}
		}
	}
	const name = "replication_jobs"
	has := func(column string) bool {
		for _, c := range r.columns[name] {
			if c.Name == column {
				return true
			}
		}
		return false
	}
	if !slices.Contains(r.order, name) || !has("status") {
		return nil
	}
	set := "status = 'paused'"
	if has("run_holder") {
		set += ", run_holder = ''"
	}
	if has("run_heartbeat_at") {
		set += ", run_heartbeat_at = NULL"
	}
	return r.exec(ctx, `UPDATE `+name+` SET `+set)
}

// pauseWalls keeps the walls of guests as they are in Proxmox until a person has
// seen what would change. The networks and addresses of a file may be old, and
// this may be a test copy of the server. See docs/guest-walls.md.
func (r *replacement) pauseWalls(ctx context.Context) error {
	if !r.present["guest_walls"] || !slices.ContainsFunc([]string{"Connection", "vdcs", "vdc_vnets", "vdc_subnets", "vdc_ipam_allocations", "tenant_network_members", "guest_walls", "guest_wall_addresses"},
		func(name string) bool { return slices.Contains(r.order, name) }) {
		return nil
	}
	return r.exec(ctx, `UPDATE guest_walls SET state = 'paused', shown = NULL`)
}

// pauseBalancers keeps the machines of balancers as they are until the provider has
// compared them with the rows. Old listeners would otherwise go to machines that serve,
// and a test copy of the server would take them for its own. See docs/load-balancers.md.
func (r *replacement) pauseBalancers(ctx context.Context) error {
	if !r.present["balancer_platforms"] || !slices.ContainsFunc([]string{"Connection", "vdcs", "vdc_vnets", "vdc_subnets", "vdc_ipam_allocations", "tenant_network_members", "public_ips", "public_ip_pools", "public_ip_cards",
		"balancer_platforms", "balancer_templates", "balancers", "balancer_machines", "balancer_certificates"},
		func(name string) bool { return slices.Contains(r.order, name) }) {
		return nil
	}
	return r.exec(ctx, `UPDATE balancer_platforms SET paused = true`)
}

// checkAdmins refuses a file that would leave nobody in charge.
func (r *replacement) checkAdmins(ctx context.Context) error {
	if !slices.ContainsFunc(r.order, func(name string) bool { return name == "users" || name == "rbac_roles" || name == "rbac_user_roles" }) {
		return nil
	}
	var left bool
	if err := r.tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM rbac_user_roles g JOIN users u ON u.id = g.user_id
		WHERE g.role_id = 'role_super_admin' AND u.enabled AND (g.expires_at IS NULL OR g.expires_at > now() AT TIME ZONE 'UTC'))`).Scan(&left); err != nil {
		return err
	}
	if !left {
		return refuse(http.StatusBadRequest, errInvalid.Error())
	}
	return nil
}
