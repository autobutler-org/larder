-- name: ClaimJob :execrows
-- The work is safe when two servers do it at once. This only spares them that.
UPDATE jobs SET until = clock_timestamp() + make_interval(secs => sqlc.arg(seconds)::float8)
WHERE name = $1 AND until <= clock_timestamp();

-- name: EndJob :exec
UPDATE jobs SET until = clock_timestamp() + make_interval(secs => sqlc.arg(seconds)::float8),
    succeeded_at = CASE WHEN sqlc.arg(succeeded)::boolean THEN clock_timestamp() ELSE succeeded_at END
WHERE name = $1;

-- name: JobAges :many
-- Without the backup, which only servers with a backup bucket report.
SELECT name, extract(epoch FROM clock_timestamp() - succeeded_at)::float8 AS seconds FROM jobs WHERE name <> 'backup' ORDER BY name;

-- name: AbandonedWrite :one
-- Locks the row, so its writer can no longer finish, and skips one that another
-- server is removing. A fetch ends after 30 minutes. A client that pushes one part
-- for longer than an hour has to send it again.
SELECT name, coalesce(upload_id, '')::text AS upload_id FROM objects
WHERE state = 'writing' AND coalesce(upload_seen_at, created_at) < now() - interval '1 hour'
ORDER BY coalesce(upload_seen_at, created_at) LIMIT 1
FOR UPDATE SKIP LOCKED;

-- name: LockAbandonedUpload :one
SELECT id FROM uploads WHERE updated_at < now() - interval '24 hours'
ORDER BY updated_at LIMIT 1
FOR UPDATE SKIP LOCKED;

-- name: HoldObject :exec
-- Waits for everyone who is about to refer to the object, and keeps others
-- from it until the transaction ends. What was committed meanwhile is visible
-- only to the next statement.
SELECT name FROM objects WHERE name = $1 FOR UPDATE;

-- name: RemoveObject :execrows
-- Call it after HoldObject. The rows of a cached object's repositories go with
-- it, if evict is set. A hosted repository always keeps its objects.
WITH gone AS (
    DELETE FROM objects
    WHERE objects.name = sqlc.arg(name) AND objects.state = 'ready'
        AND NOT EXISTS (SELECT 1 FROM contents WHERE contents.object = objects.name AND (contents.upstream = '' OR NOT sqlc.arg(evict)::boolean))
    RETURNING objects.name, objects.size, objects.hosted
)
INSERT INTO removed_objects (name, size, hosted, delete_after)
SELECT gone.name, gone.size::bigint, gone.hosted, now() + CASE WHEN gone.hosted THEN interval '8 days' ELSE interval '6 hours' END FROM gone;

-- name: UnusedObjects :many
SELECT name, digest FROM objects
WHERE state = 'ready' AND NOT EXISTS (SELECT 1 FROM contents WHERE contents.object = objects.name)
LIMIT 1000;

-- name: LeastRecentlyUsed :many
SELECT objects.name, objects.digest, objects.size::bigint AS size FROM objects
JOIN contents ON contents.object = objects.name
WHERE objects.state = 'ready'
GROUP BY objects.name
HAVING bool_and(contents.upstream <> '')
ORDER BY max(contents.used_at), objects.name
LIMIT 1000;

-- name: DueObjects :many
SELECT name, size, hosted FROM removed_objects WHERE delete_after <= now() ORDER BY delete_after LIMIT 1000;

-- name: ForgetRemoved :exec
DELETE FROM removed_objects WHERE name = ANY (sqlc.arg(names)::text[]);

-- name: UnreadManifests :many
SELECT repository, digest FROM contents
WHERE upstream = '' AND kind = 'manifest' AND needs IS NULL
    AND (repository, digest) > (sqlc.arg(after_repository)::text, sqlc.arg(after_digest)::text)
ORDER BY repository, digest LIMIT 100;

-- name: SetNeeds :exec
UPDATE contents SET needs = sqlc.arg(needs)::text[]
WHERE upstream = '' AND repository = $1 AND kind = 'manifest' AND digest = $2;

-- name: LockUnreferenced :many
-- Hosted blobs that no manifest names, a day after someone last pushed or
-- checked them.
SELECT blob.repository, blob.digest FROM contents AS blob
WHERE blob.upstream = '' AND blob.kind = 'blob' AND blob.used_at < now() - interval '24 hours'
    AND NOT EXISTS (
        SELECT 1 FROM contents AS manifest
        WHERE manifest.upstream = '' AND manifest.repository = blob.repository AND manifest.kind = 'manifest'
            AND (manifest.needs IS NULL OR manifest.needs @> ARRAY[blob.digest])
    )
LIMIT 1000
FOR UPDATE OF blob SKIP LOCKED;

-- name: DeleteUnreferenced :execrows
-- Asks again, since a manifest may have been committed before the lock.
DELETE FROM contents AS blob
WHERE blob.upstream = '' AND blob.kind = 'blob' AND blob.used_at < now() - interval '24 hours'
    AND (blob.repository, blob.digest) IN (SELECT unnest(sqlc.arg(repositories)::text[]), unnest(sqlc.arg(digests)::text[]))
    AND NOT EXISTS (
        SELECT 1 FROM contents AS manifest
        WHERE manifest.upstream = '' AND manifest.repository = blob.repository AND manifest.kind = 'manifest'
            AND (manifest.needs IS NULL OR manifest.needs @> ARRAY[blob.digest])
    );

-- name: HasTurn :one
SELECT EXISTS (SELECT 1 FROM bucket_turns WHERE name = $1);

-- name: BeginTurn :exec
INSERT INTO bucket_turns (name) VALUES ($1);

-- name: DeleteOldTurns :exec
-- Call it once the bucket has a new one.
DELETE FROM bucket_turns WHERE created_at < now() - interval '1 hour';

-- name: HoldUnknown :exec
UPDATE jobs SET hold_until = greatest(hold_until, now() + interval '8 days') WHERE name = 'sweep';

-- name: NoticeUnknown :exec
-- An object's row is there before the object, so one without a row has lost it.
INSERT INTO unknown_objects (name, size)
SELECT listed.name, listed.size
FROM (SELECT unnest(sqlc.arg(names)::text[]) AS name, unnest(sqlc.arg(sizes)::bigint[]) AS size) AS listed
WHERE NOT EXISTS (SELECT 1 FROM objects WHERE objects.name = listed.name)
    AND NOT EXISTS (SELECT 1 FROM removed_objects WHERE removed_objects.name = listed.name)
ON CONFLICT (name) DO UPDATE SET seen_at = excluded.seen_at;

-- name: DeleteUnlisted :exec
DELETE FROM unknown_objects WHERE seen_at < $1;

-- name: UnknownObjects :many
-- None if the database is empty, or was not the bucket's all the time.
SELECT name, size FROM unknown_objects
WHERE noticed_at < now() - interval '48 hours'
    AND NOT EXISTS (SELECT 1 FROM objects WHERE objects.name = unknown_objects.name)
    AND NOT EXISTS (SELECT 1 FROM removed_objects WHERE removed_objects.name = unknown_objects.name)
    AND EXISTS (SELECT 1 FROM objects WHERE objects.state = 'ready')
    AND EXISTS (SELECT 1 FROM jobs WHERE jobs.name = 'sweep' AND jobs.hold_until < now())
LIMIT 1000;

-- name: ForgetUnknown :exec
DELETE FROM unknown_objects WHERE name = ANY (sqlc.arg(names)::text[]);
