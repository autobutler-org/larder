package db

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Limits is what the database server is and allows.
type Limits struct {
	// Version is server_version_num, such as 180001.
	Version int
	// Connections is how many this user may open to this database at once, with
	// those that exist.
	Connections int
}

// ReadLimits asks the server for its limits. sqlc does not know the system
// tables, so the query is here. Reserved connections are for administrators. A
// database and a role can have limits of their own, which are -1 without one.
func ReadLimits(ctx context.Context, pool *pgxpool.Pool) (l Limits, err error) {
	err = pool.QueryRow(ctx, `SELECT current_setting('server_version_num')::int,
	least(
		current_setting('max_connections')::int
			- current_setting('superuser_reserved_connections')::int
			- coalesce(current_setting('reserved_connections', true), '0')::int,
		(SELECT nullif(datconnlimit, -1) FROM pg_catalog.pg_database WHERE datname = current_database()),
		(SELECT nullif(rolconnlimit, -1) FROM pg_catalog.pg_roles WHERE rolname = current_user)
	)::int`).Scan(&l.Version, &l.Connections)
	if err != nil {
		return Limits{}, fmt.Errorf("read the limits of the database: %w", err)
	}
	return l, nil
}
