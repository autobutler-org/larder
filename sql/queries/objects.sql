-- name: FindContent :one
-- The data key comes with the object it opens, so no server can hold an old one.
SELECT objects.name, objects.size::bigint AS size, objects.header_sha256, contents.media_type, data_keys.wrapped
FROM contents
JOIN objects ON objects.name = contents.object
JOIN data_keys ON data_keys.id = objects.data_key
WHERE contents.upstream = $1 AND contents.repository = $2 AND contents.kind = $3 AND contents.digest = $4
    AND objects.state = 'ready';

-- name: BeginObject :exec
INSERT INTO objects (name, digest, data_key) VALUES ($1, $2, $3);

-- name: LockDigest :exec
-- Held until the transaction ends, so servers finishing the same digest take
-- turns.
SELECT pg_advisory_xact_lock(hashtextextended('larder digest ' || sqlc.arg(digest)::text, 0));

-- name: FinishObject :exec
-- Does nothing when the digest already has a ready object. Call it after
-- LockDigest.
UPDATE objects SET state = 'ready', size = sqlc.arg(size)::bigint, header_sha256 = sqlc.arg(header_sha256)::bytea
WHERE objects.name = sqlc.arg(name) AND objects.state = 'writing'
    AND NOT EXISTS (SELECT 1 FROM objects AS other WHERE other.digest = objects.digest AND other.state = 'ready');

-- name: ReadyObject :one
-- Keeps the object's row from being deleted until the transaction ends.
SELECT name FROM objects WHERE digest = $1 AND state = 'ready' FOR KEY SHARE;

-- name: UpsertContent :exec
INSERT INTO contents (upstream, repository, kind, digest, object, media_type) VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (upstream, repository, kind, digest) DO UPDATE SET object = excluded.object, media_type = excluded.media_type;

-- name: DeleteObject :exec
DELETE FROM objects WHERE name = $1;

-- name: TotalSize :one
SELECT coalesce(sum(size), 0)::bigint FROM objects WHERE state = 'ready';
