-- name: BeginUpload :exec
INSERT INTO uploads (id, repository) VALUES ($1, $2);

-- name: UploadSize :one
SELECT size FROM uploads WHERE id = $1 AND repository = $2;

-- name: LockUpload :one
-- Held until the transaction ends, so servers with the same chunk take turns.
SELECT size FROM uploads WHERE id = $1 AND repository = $2 FOR UPDATE;

-- name: FinishSegment :execrows
UPDATE objects SET state = 'segment', digest = sqlc.arg(digest), size = sqlc.arg(size)::bigint, header_sha256 = sqlc.arg(header_sha256)::bytea, mac = sqlc.arg(mac)::bytea
WHERE name = sqlc.arg(name) AND state = 'writing';

-- name: InsertSegment :exec
INSERT INTO upload_segments (upload, start, object, mac) VALUES ($1, $2, $3, $4);

-- name: GrowUpload :exec
UPDATE uploads SET size = size + sqlc.arg(received)::bigint, updated_at = now() WHERE id = sqlc.arg(id);

-- name: Segments :many
SELECT upload_segments.start, upload_segments.mac AS segment_mac, objects.name, objects.digest, objects.size::bigint AS size, objects.header_sha256, objects.mac,
    data_keys.id AS key_id, data_keys.wrapped, data_keys.mac AS key_mac
FROM upload_segments
JOIN objects ON objects.name = upload_segments.object
JOIN data_keys ON data_keys.id = objects.data_key
WHERE upload_segments.upload = $1
ORDER BY upload_segments.start;

-- name: AbandonSegments :many
-- Marks the segments of an upload as unfinished writes, which nothing can use
-- any more. One that became a blob is left alone.
UPDATE objects SET state = 'writing', size = NULL, header_sha256 = NULL, mac = NULL
WHERE state = 'segment' AND name IN (SELECT object FROM upload_segments WHERE upload = $1)
RETURNING name;

-- name: DeleteUpload :exec
DELETE FROM uploads WHERE id = $1;

-- name: HeldReferences :many
-- Which of these digests a hosted repository has. Neither they nor their
-- objects can be removed until the transaction ends.
SELECT contents.kind, contents.digest FROM contents
JOIN objects ON objects.name = contents.object
WHERE contents.upstream = '' AND contents.repository = sqlc.arg(repository)
    AND (contents.kind = 'blob' AND contents.digest = ANY (sqlc.arg(blobs)::text[]) OR contents.kind = 'manifest' AND contents.digest = ANY (sqlc.arg(manifests)::text[]))
ORDER BY contents.kind, contents.digest
FOR KEY SHARE OF contents, objects;

-- name: UpsertTag :exec
INSERT INTO hosted_tags (repository, tag, digest, mac) VALUES ($1, $2, $3, $4)
ON CONFLICT (repository, tag) DO UPDATE SET digest = excluded.digest, mac = excluded.mac, updated_at = now();

-- name: InsertReferrer :exec
INSERT INTO hosted_referrers (repository, subject, digest) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING;

-- name: FindTag :one
SELECT hosted_tags.digest, hosted_tags.mac, data_keys.id AS key_id, data_keys.wrapped, data_keys.mac AS key_mac
FROM hosted_tags
JOIN contents ON contents.upstream = '' AND contents.repository = hosted_tags.repository AND contents.kind = 'manifest' AND contents.digest = hosted_tags.digest
JOIN objects ON objects.name = contents.object
JOIN data_keys ON data_keys.id = objects.data_key
WHERE hosted_tags.repository = $1 AND hosted_tags.tag = $2;

-- name: ListTags :many
SELECT tag FROM hosted_tags WHERE repository = $1 AND tag > sqlc.arg(after)::text ORDER BY tag LIMIT $2;

-- name: HasRepository :one
SELECT EXISTS (SELECT 1 FROM contents WHERE upstream = '' AND repository = $1);

-- name: ListReferrers :many
SELECT digest FROM hosted_referrers WHERE repository = $1 AND subject = $2 ORDER BY digest;

-- name: DeleteContent :execrows
DELETE FROM contents WHERE upstream = '' AND repository = $1 AND kind = $2 AND digest = $3;

-- name: DeleteTag :execrows
DELETE FROM hosted_tags WHERE repository = $1 AND tag = $2;
