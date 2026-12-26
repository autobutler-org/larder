-- name: FindContent :one
-- The data key comes with the object it opens, so no server can hold an old one.
SELECT objects.name, objects.size::bigint AS size, objects.header_sha256, objects.mac AS object_mac, contents.media_type, contents.mac,
    (contents.used_at < now() - interval '10 minutes')::boolean AS idle,
    data_keys.id AS key_id, data_keys.wrapped, data_keys.mac AS key_mac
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
-- LockDigest. The state it must be in is 'writing', or 'segment' for one that
-- turned out to be a whole blob.
UPDATE objects SET state = 'ready', digest = sqlc.arg(digest), size = sqlc.arg(size)::bigint, header_sha256 = sqlc.arg(header_sha256)::bytea, mac = sqlc.arg(mac)::bytea
WHERE objects.name = sqlc.arg(name) AND objects.state = sqlc.arg(state)
    AND NOT EXISTS (SELECT 1 FROM objects AS other WHERE other.digest = sqlc.arg(digest) AND other.state = 'ready');

-- name: ReadyObject :one
-- Keeps the object's row from being deleted until the transaction ends.
SELECT objects.name, objects.size::bigint AS size, objects.header_sha256, objects.mac, data_keys.id AS key_id, data_keys.wrapped, data_keys.mac AS key_mac
FROM objects
JOIN data_keys ON data_keys.id = objects.data_key
WHERE objects.digest = $1 AND objects.state = 'ready'
FOR KEY SHARE OF objects;

-- name: UpsertContent :exec
INSERT INTO contents (upstream, repository, kind, digest, object, media_type, mac) VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (upstream, repository, kind, digest) DO UPDATE SET object = excluded.object, media_type = excluded.media_type, mac = excluded.mac, used_at = now();

-- name: UseContent :execrows
UPDATE contents SET used_at = now() WHERE upstream = $1 AND repository = $2 AND kind = $3 AND digest = $4;

-- name: MarkHosted :exec
UPDATE objects SET hosted = true WHERE name = $1 AND NOT hosted;

-- name: ShareObject :one
-- Keeps the object from being removed until the transaction ends.
SELECT name FROM objects WHERE name = $1 AND state = 'ready' FOR KEY SHARE;

-- name: DeleteObject :exec
DELETE FROM objects WHERE name = $1;

-- name: ForgetCached :exec
-- Forgets an object the bucket does not have, unless a hosted repository needs
-- it: that one cannot be fetched again. Call it after HoldObject.
DELETE FROM objects WHERE name = $1
    AND NOT EXISTS (SELECT 1 FROM contents WHERE contents.object = objects.name AND contents.upstream = '');

-- name: ObjectExists :one
SELECT EXISTS (SELECT 1 FROM objects WHERE name = $1);

-- name: TotalSize :one
-- What a hosted repository needs, or an upload may still become, is hosted.
SELECT coalesce(sum(size) FILTER (WHERE NOT hosted), 0)::bigint AS cached, coalesce(sum(size) FILTER (WHERE hosted), 0)::bigint AS hosted,
    (SELECT coalesce(sum(removed_objects.size), 0)::bigint FROM removed_objects) AS removed
FROM (
    SELECT size, state = 'segment' OR EXISTS (SELECT 1 FROM contents WHERE contents.object = objects.name AND contents.upstream = '') AS hosted
    FROM objects WHERE state <> 'writing'
) AS sized;

-- name: KeepUpload :execrows
-- Records the multipart upload of an object, and later that it goes on.
UPDATE objects SET upload_id = sqlc.arg(upload_id)::text, upload_seen_at = now() WHERE name = sqlc.arg(name) AND state = 'writing';
