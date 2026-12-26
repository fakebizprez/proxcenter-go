// Package database opens the PostgreSQL database that Go shares with Node.
package database

import (
	"context"
	"errors"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Options that only Node's libraries read. PostgreSQL would refuse them.
var nodeOnly = []string{"schema", "connection_limit", "pool_timeout", "connect_timeout", "socket_timeout", "pgbouncer",
	"statement_cache_size", "sslaccept", "sslidentity", "uselibpqcompat", "ssl"}

// Open returns a pool for a DATABASE_URL as Node reads it. It does not wait for
// the database. maxConns is 10 when zero, as in Node.
func Open(ctx context.Context, address string, maxConns int32) (*pgxpool.Pool, error) {
	config, err := parse(address, maxConns)
	if err != nil {
		return nil, err
	}
	return pgxpool.NewWithConfig(ctx, config)
}

func parse(address string, maxConns int32) (*pgxpool.Config, error) {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("DATABASE_URL is not a postgresql:// address") // the address can hold a password
	}
	q := u.Query()
	schema := q.Get("schema")

	// Node checks the server's certificate in every mode but these. Its library
	// treats "require" as "verify-full" unless told to act like libpq.
	if q.Get("uselibpqcompat") != "true" {
		switch q.Get("sslmode") {
		case "", "disable":
			q.Set("sslmode", "disable")
		case "no-verify":
			q.Set("sslmode", "require")
		default:
			q.Set("sslmode", "verify-full")
		}
	}
	if q.Get("sslrootcert") == "system" {
		q.Del("sslrootcert")
	}
	for _, name := range nodeOnly {
		q.Del(name)
	}
	u.RawQuery = q.Encode()
	config, err := pgxpool.ParseConfig(u.String())
	if err != nil {
		return nil, err // pgx hides the password
	}
	if schema != "" {
		config.ConnConfig.RuntimeParams["search_path"] = schema
	}
	config.ConnConfig.ConnectTimeout = 10 * time.Second
	config.MaxConns = 10
	if maxConns > 0 {
		config.MaxConns = maxConns
	}
	return config, nil
}

// Duplicate reports whether a row was refused because there is one like it already.
func Duplicate(err error) bool {
	var e *pgconn.PgError
	return errors.As(err, &e) && e.Code == "23505"
}
