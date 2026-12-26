-- name: Now :one
-- The one clock every server uses for ages and expiries.
SELECT now()::timestamptz;

-- name: InsertManifest :exec
-- The first server to see a manifest starts its clock.
INSERT INTO manifests (upstream, repository, digest, first_seen, children, subject, data_key, mac)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (upstream, repository, digest) DO NOTHING;

-- name: Lineage :many
-- The rows of the digests, of all manifests that name them, directly or not,
-- and of the images those describe.
WITH RECURSIVE line(digest) AS (
    SELECT unnest(sqlc.arg(digests)::text[])
    UNION
    SELECT up.digest
    FROM line
    CROSS JOIN LATERAL (
        SELECT parent.digest FROM manifests AS parent
        WHERE parent.upstream = sqlc.arg(upstream) AND parent.repository = sqlc.arg(repository) AND parent.children @> ARRAY[line.digest]
        UNION ALL
        SELECT own.subject FROM manifests AS own
        WHERE own.upstream = sqlc.arg(upstream) AND own.repository = sqlc.arg(repository) AND own.digest = line.digest AND own.subject <> ''
    ) AS up
)
SELECT manifests.digest, manifests.first_seen, manifests.children, manifests.subject, manifests.data_key, manifests.mac
FROM manifests
JOIN line ON line.digest = manifests.digest
WHERE manifests.upstream = sqlc.arg(upstream) AND manifests.repository = sqlc.arg(repository);

-- name: TagHistory :many
SELECT digest, pointed_at, data_key, mac FROM tags
WHERE upstream = $1 AND repository = $2 AND tag = $3
ORDER BY pointed_at DESC, digest;

-- name: PointTag :exec
INSERT INTO tags (upstream, repository, tag, digest, pointed_at, data_key, mac) VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (upstream, repository, tag, digest) DO UPDATE SET pointed_at = excluded.pointed_at, data_key = excluded.data_key, mac = excluded.mac;
