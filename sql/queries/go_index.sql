-- name: LockGoIndex :one
-- Held until the transaction ends, so one server at a time reads the index. A
-- server that hangs in the middle loses its session, and with it the lock.
SELECT coalesce(pg_try_advisory_xact_lock(hashtextextended('larder go index ' || current_schema(), 0))
    AND set_config('idle_in_transaction_session_timeout', '120s', true) <> '', false)::boolean;

-- name: GoIndexState :one
SELECT since, until, ready, data_key, mac FROM go_index_state;

-- name: InitGoIndexState :exec
INSERT INTO go_index_state (since, until, ready, data_key, mac) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (one) DO NOTHING;

-- name: SaveGoIndexState :exec
-- succeeded says that this read reached the end of the index.
UPDATE go_index_state SET since = sqlc.arg(since), until = sqlc.arg(until), ready = sqlc.arg(ready), data_key = sqlc.arg(data_key), mac = sqlc.arg(mac),
    succeeded_at = CASE WHEN sqlc.arg(succeeded)::boolean THEN now() ELSE succeeded_at END;

-- name: AddGoIndexEntries :exec
-- The first time an entry gives stays.
INSERT INTO go_index (module, version, cached_at, data_key, mac)
SELECT unnest(sqlc.arg(modules)::text[]), unnest(sqlc.arg(versions)::text[]), unnest(sqlc.arg(times)::timestamptz[]), sqlc.arg(data_key)::bigint, unnest(sqlc.arg(macs)::bytea[])
ON CONFLICT (module, version) DO NOTHING;

-- name: PruneGoIndex :exec
-- Keeps the entry of a version first seen since settled: without the entry it
-- would count as unknown until the index is read past that moment.
DELETE FROM go_index WHERE cached_at < sqlc.arg(oldest) AND NOT EXISTS (
    SELECT 1 FROM go_versions
    WHERE go_versions.module = go_index.module AND go_versions.version = go_index.version AND go_versions.first_seen > sqlc.arg(settled)
);

-- name: GoIndexEntries :many
SELECT version, cached_at, data_key, mac FROM go_index WHERE module = $1 AND version = ANY(sqlc.arg(versions)::text[]);

-- name: GoIndexAge :one
SELECT extract(epoch FROM now() - succeeded_at)::float8 AS seconds FROM go_index_state;

-- name: InsertGoVersion :exec
INSERT INTO go_versions (module, version, first_seen, committed_at, data_key, mac) VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (module, version) DO NOTHING;

-- name: GoVersions :many
SELECT version, first_seen, committed_at, data_key, mac FROM go_versions WHERE module = $1 AND version = ANY(sqlc.arg(versions)::text[]);
