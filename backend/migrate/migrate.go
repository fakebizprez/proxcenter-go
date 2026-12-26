// Package migrate brings the database to the form that this program needs. A
// migration is a file in sql, named by its time. It never changes once it was
// released, because databases that have it do not run it again.
package migrate

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed sql
var own embed.FS

// lock is the one that Node took too, so that no two servers migrate at once.
const lock = 0x50524D49

// file is a migration.
type file struct{ name, sql, sum string }

func read(files fs.FS) ([]file, error) {
	names, err := fs.Glob(files, "*.sql")
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	var out []file
	for _, n := range names {
		raw, err := fs.ReadFile(files, n)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		out = append(out, file{strings.TrimSuffix(n, ".sql"), string(raw), hex.EncodeToString(sum[:])})
	}
	return out, nil
}

// Run brings the database up to date.
func Run(ctx context.Context, db *pgxpool.Pool, log *slog.Logger) error {
	files, err := fs.Sub(own, "sql")
	if err != nil {
		return err
	}
	return Apply(ctx, db, log, files)
}

// Fresh reports whether no program that knows of other servers used the database
// yet, so that nothing can be at work on it.
func Fresh(ctx context.Context, db *pgxpool.Pool) (fresh bool, err error) {
	err = db.QueryRow(ctx, `SELECT to_regclass('servers') IS NULL`).Scan(&fresh)
	return fresh, err
}

// Apply does the migrations that a database does not have yet, each in a
// transaction of its own. It takes over a database that Prisma migrated, and
// refuses one that a newer program changed.
func Apply(ctx context.Context, db *pgxpool.Pool, log *slog.Logger, files fs.FS) error {
	all, err := read(files)
	if err != nil {
		return fmt.Errorf("read the migrations: %w", err)
	}
	c, err := db.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("migrate the database: %w", err)
	}
	defer c.Release()
	if _, err := c.Exec(ctx, `SELECT pg_advisory_lock($1)`, lock); err != nil {
		return fmt.Errorf("wait for another migration: %w", err)
	}
	defer func() { _, _ = c.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, lock) }()
	done, err := applied(ctx, c.Conn(), all)
	if err != nil {
		return err
	}
	for _, f := range all {
		if done[f.name] {
			delete(done, f.name)
			continue
		}
		err := pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			if _, err := tx.Conn().PgConn().Exec(ctx, f.sql).ReadAll(); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (name, sum) VALUES ($1, $2)`, f.name, f.sum)
			return err
		})
		if mixed(err) {
			return fmt.Errorf("the migration %s changed nothing, because the database has parts of it already although it is not noted. Usually a copy was restored over a newer one. Restore it into an empty database, as docs/install.md says under \"Going back\": %w", f.name, err)
		}
		if err != nil {
			return fmt.Errorf("the migration %s failed and changed nothing: %w", f.name, err)
		}
		log.Info("migrated the database", "migration", f.name)
	}
	if len(done) > 0 {
		var names []string
		for n := range done {
			names = append(names, n)
		}
		return fmt.Errorf("the database was changed by a newer version of ProxCenter (%s). Start that version, or go back to a copy of the database from before", slices.Max(names))
	}
	return nil
}

// mixed reports whether a migration failed because what it makes is there already.
func mixed(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && slices.Contains([]string{"42P07", "42701", "42710"}, pg.Code) // a table or an index, a column, and a type or a constraint
}

// applied returns the migrations that a database has.
func applied(ctx context.Context, c *pgx.Conn, all []file) (map[string]bool, error) {
	var ours, prisma bool
	if err := c.QueryRow(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL, to_regclass('_prisma_migrations') IS NOT NULL`).Scan(&ours, &prisma); err != nil {
		return nil, fmt.Errorf("look at the database: %w", err)
	}
	if !ours {
		if err := pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, sum TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil || !prisma {
				return err
			}
			return takeOver(ctx, tx, all)
		}); err != nil {
			return nil, fmt.Errorf("take over the database: %w", err)
		}
	}
	rows, err := c.Query(ctx, `SELECT name FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("read which migrations were done: %w", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read which migrations were done: %w", err)
	}
	out := map[string]bool{}
	for _, n := range names {
		out[n] = true
	}
	return out, nil
}

// takeOver notes what Prisma did.
func takeOver(ctx context.Context, tx pgx.Tx, all []file) error {
	rows, err := tx.Query(ctx, `SELECT migration_name, finished_at IS NOT NULL FROM _prisma_migrations WHERE rolled_back_at IS NULL`)
	if err != nil {
		return err
	}
	var name string
	var finished bool
	var names []string
	if _, err := pgx.ForEachRow(rows, []any{&name, &finished}, func() error {
		if !finished {
			return fmt.Errorf("Prisma did not finish the migration %s. Repair the database with the old version first", name)
		}
		names = append(names, name)
		return nil
	}); err != nil {
		return err
	}
	for _, n := range names {
		sum := ""
		if i := slices.IndexFunc(all, func(f file) bool { return f.name == n }); i >= 0 {
			sum = all[i].sum
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (name, sum) VALUES ($1, $2)`, n, sum); err != nil {
			return err
		}
	}
	return nil
}
