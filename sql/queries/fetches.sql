-- name: ClaimFetch :one
-- Every time in this file is the database's, so servers whose clocks differ
-- agree. Returns no row while another claim runs or a failure is remembered.
INSERT INTO fetches (upstream, repository, kind, reference, until)
VALUES ($1, $2, $3, $4, clock_timestamp() + make_interval(secs => sqlc.arg(seconds)::float8))
ON CONFLICT (upstream, repository, kind, reference) DO UPDATE SET fence = DEFAULT, failure = NULL, until = excluded.until,
    object = NULL, size = NULL, header_sha256 = NULL, mac = NULL, parts = 0
WHERE fetches.until <= clock_timestamp()
RETURNING fence;

-- name: FindFailure :one
SELECT failure::text FROM fetches
WHERE upstream = $1 AND repository = $2 AND kind = $3 AND reference = $4 AND failure IS NOT NULL AND until > clock_timestamp();

-- name: RenewFetch :execrows
UPDATE fetches SET until = clock_timestamp() + make_interval(secs => sqlc.arg(seconds)::float8)
WHERE fence = $1 AND until > clock_timestamp();

-- name: ShareFetch :execrows
UPDATE fetches SET object = sqlc.arg(object)::text, size = sqlc.arg(size)::bigint, header_sha256 = sqlc.arg(header_sha256)::bytea, mac = sqlc.arg(mac)::bytea
WHERE fence = $1 AND until > clock_timestamp();

-- name: AddSharedPart :execrows
UPDATE fetches SET parts = parts + 1 WHERE fence = $1 AND until > clock_timestamp();

-- name: FindShared :one
SELECT objects.name, fetches.size::bigint AS size, fetches.header_sha256, fetches.mac, fetches.parts,
    data_keys.id AS key_id, data_keys.wrapped, data_keys.mac AS key_mac
FROM fetches
JOIN objects ON objects.name = fetches.object
JOIN data_keys ON data_keys.id = objects.data_key
WHERE fetches.upstream = $1 AND fetches.repository = $2 AND fetches.kind = $3 AND fetches.reference = $4
    AND fetches.failure IS NULL AND fetches.until > clock_timestamp();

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

-- name: TagCheckAge :one
SELECT extract(epoch FROM clock_timestamp() - checked_at)::float8 AS seconds FROM tag_checks
WHERE upstream = $1 AND repository = $2 AND tag = $3;

-- name: CheckTag :exec
INSERT INTO tag_checks (upstream, repository, tag, checked_at) VALUES ($1, $2, $3, clock_timestamp())
ON CONFLICT (upstream, repository, tag) DO UPDATE SET checked_at = excluded.checked_at;

-- name: DeleteTagCheck :exec
DELETE FROM tag_checks WHERE upstream = $1 AND repository = $2 AND tag = $3;
