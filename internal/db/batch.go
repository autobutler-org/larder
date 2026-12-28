package db

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// queue adds a generated query to b, which puts its rows in out. The columns
// go to the fields of T by position, as sqlc wrote them.
func queue[T any](b *pgx.Batch, out *[]T, row pgx.RowToFunc[T], sql string, args ...any) {
	b.Queue(sql, args...).Query(func(rows pgx.Rows) (err error) {
		*out, err = pgx.CollectRows(rows, row)
		return err
	})
}

// GoModuleRows is what ReadGoModule reads.
type GoModuleRows struct {
	Now  time.Time
	Keys []DataKeysRow
	// State has one row, or none before the index was first read.
	State   []GoIndexStateRow
	Entries []GoIndexEntriesRow
	Seen    []GoVersionsRow
}

// ReadGoModule runs Now, GoIndexState, GoIndexEntries, GoVersions and DataKeys
// in this order and in one round trip. Each sees at least what the ones before
// it saw. Without versions it leaves the entries and versions out.
func ReadGoModule(ctx context.Context, pool *pgxpool.Pool, module string, versions []string) (read GoModuleRows, err error) {
	var b pgx.Batch
	b.Queue(now).QueryRow(func(row pgx.Row) error { return row.Scan(&read.Now) })
	queue(&b, &read.State, pgx.RowToStructByPos[GoIndexStateRow], goIndexState)
	if len(versions) > 0 {
		queue(&b, &read.Entries, pgx.RowToStructByPos[GoIndexEntriesRow], goIndexEntries, module, versions)
		queue(&b, &read.Seen, pgx.RowToStructByPos[GoVersionsRow], goVersions, module, versions)
	}
	// Last, so that it has the key of every row above.
	queue(&b, &read.Keys, pgx.RowToStructByPos[DataKeysRow], dataKeys)
	err = pool.SendBatch(ctx, &b).Close()
	return read, err
}

// TagRows is what ReadTag reads.
type TagRows struct {
	History []TagHistoryRow
	// Age has one row, or none if the upstream was never asked.
	Age  []float64
	Keys []DataKeysRow
}

// ReadTag runs TagHistory, TagCheckAge and DataKeys in one round trip.
func ReadTag(ctx context.Context, pool *pgxpool.Pool, upstream, repository, tag string) (read TagRows, err error) {
	var b pgx.Batch
	queue(&b, &read.History, pgx.RowToStructByPos[TagHistoryRow], tagHistory, upstream, repository, tag)
	queue(&b, &read.Age, pgx.RowTo[float64], tagCheckAge, upstream, repository, tag)
	queue(&b, &read.Keys, pgx.RowToStructByPos[DataKeysRow], dataKeys)
	err = pool.SendBatch(ctx, &b).Close()
	return read, err
}
