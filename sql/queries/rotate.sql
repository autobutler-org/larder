-- name: OldHostedObject :one
-- The next hosted object that is not encrypted to the newest data key.
SELECT objects.name, objects.digest, objects.size::bigint AS size, objects.header_sha256, objects.mac,
    data_keys.id AS key_id, data_keys.wrapped, data_keys.mac AS key_mac
FROM objects
JOIN data_keys ON data_keys.id = objects.data_key
WHERE objects.state = 'ready' AND objects.name > sqlc.arg(after) AND objects.data_key < (SELECT max(id) FROM data_keys)
    AND EXISTS (SELECT 1 FROM contents WHERE contents.object = objects.name AND contents.upstream = '')
ORDER BY objects.name LIMIT 1;

-- name: CountOldWrites :one
-- Pushes and fetches in progress that began before the newest data key.
SELECT count(*) FROM objects
WHERE state IN ('writing', 'segment') AND data_key < (SELECT max(id) FROM data_keys) AND coalesce(upload_seen_at, created_at) > now() - interval '1 hour';

-- name: ReplaceObject :execrows
UPDATE objects SET state = 'replaced', replaced_at = now() WHERE name = $1 AND state = 'ready';

-- name: ObjectContents :many
-- Locked against a delete, and not against a manifest that names them.
SELECT upstream, repository, kind, digest, media_type, mac FROM contents WHERE object = $1
ORDER BY upstream, repository, kind
FOR NO KEY UPDATE;

-- name: MoveContent :exec
UPDATE contents SET object = $5, mac = $6 WHERE upstream = $1 AND repository = $2 AND kind = $3 AND digest = $4;

-- name: ManifestTags :many
SELECT tag, mac FROM hosted_tags WHERE repository = $1 AND digest = $2 ORDER BY tag FOR UPDATE;

-- name: SignHostedTag :exec
UPDATE hosted_tags SET mac = $3 WHERE repository = $1 AND tag = $2;
