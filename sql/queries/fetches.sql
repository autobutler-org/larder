-- Every time here is the database's, so servers whose clocks differ agree.

-- name: ClaimFetch :one
-- Returns no row while another claim runs or a failure is remembered.
INSERT INTO fetches (upstream, repository, kind, reference, until)
VALUES ($1, $2, $3, $4, clock_timestamp() + make_interval(secs => sqlc.arg(seconds)::float8))
ON CONFLICT (upstream, repository, kind, reference) DO UPDATE SET fence = DEFAULT, failure = NULL, until = excluded.until
WHERE fetches.until <= clock_timestamp()
RETURNING fence;

-- name: FindFailure :one
SELECT failure::text FROM fetches
WHERE upstream = $1 AND repository = $2 AND kind = $3 AND reference = $4 AND failure IS NOT NULL AND until > clock_timestamp();

-- name: RenewFetch :execrows
UPDATE fetches SET until = clock_timestamp() + make_interval(secs => sqlc.arg(seconds)::float8)
WHERE fence = $1 AND until > clock_timestamp();

-- name: EndFetch :execrows
-- Deletes nothing once the claim has run out. In a transaction, nobody else
-- can claim the item until it ends.
DELETE FROM fetches WHERE fence = $1 AND until > clock_timestamp();

-- name: FailFetch :execrows
UPDATE fetches SET failure = sqlc.arg(failure)::text, until = clock_timestamp() + make_interval(secs => sqlc.arg(seconds)::float8)
WHERE fence = $1 AND until > clock_timestamp();

-- name: DeleteOldFetches :exec
DELETE FROM fetches WHERE until < clock_timestamp() - interval '1 hour';

-- name: PauseUpstream :exec
INSERT INTO pauses (upstream, until) VALUES ($1, clock_timestamp() + make_interval(secs => sqlc.arg(seconds)::float8))
ON CONFLICT (upstream) DO UPDATE SET until = greatest(pauses.until, excluded.until);

-- name: FindPause :one
SELECT extract(epoch FROM until - clock_timestamp())::float8 AS seconds FROM pauses
WHERE upstream = $1 AND until > clock_timestamp();

-- name: FindTag :one
SELECT tags.digest, extract(epoch FROM clock_timestamp() - tags.checked_at)::float8 AS age, tags.mac,
    data_keys.id AS key_id, data_keys.wrapped, data_keys.mac AS key_mac
FROM tags
JOIN data_keys ON data_keys.id = tags.data_key
WHERE tags.upstream = $1 AND tags.repository = $2 AND tags.tag = $3;

-- name: UpsertTag :exec
INSERT INTO tags (upstream, repository, tag, digest, checked_at, data_key, mac) VALUES ($1, $2, $3, $4, clock_timestamp(), $5, $6)
ON CONFLICT (upstream, repository, tag) DO UPDATE
SET digest = excluded.digest, checked_at = excluded.checked_at, data_key = excluded.data_key, mac = excluded.mac;

-- name: DeleteTag :exec
DELETE FROM tags WHERE upstream = $1 AND repository = $2 AND tag = $3;
