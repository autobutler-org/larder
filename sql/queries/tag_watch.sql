-- name: InsertSighting :exec
-- The earliest time counts.
INSERT INTO sightings (upstream, repository, digest, seen_at, data_key, mac) VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (upstream, repository, digest) DO UPDATE SET seen_at = excluded.seen_at, data_key = excluded.data_key, mac = excluded.mac
WHERE excluded.seen_at < sightings.seen_at;

-- name: Sightings :many
SELECT digest, seen_at, data_key, mac FROM sightings
WHERE upstream = $1 AND repository = $2 AND digest = ANY(sqlc.arg(digests)::text[]);

-- name: UseRepository :exec
-- Writes at most once a day per repository, since every pull comes here.
INSERT INTO repositories (upstream, repository) VALUES ($1, $2)
ON CONFLICT (upstream, repository) DO UPDATE SET used_at = excluded.used_at
WHERE repositories.used_at < excluded.used_at - interval '1 day';

-- name: DeleteUnusedRepositories :exec
DELETE FROM repositories WHERE used_at < now() - interval '30 days';

-- name: DueRepositories :many
SELECT upstream, repository FROM repositories
WHERE upstream = ANY(sqlc.arg(upstreams)::text[]) AND (watched_at IS NULL OR watched_at <= now() - interval '1 hour')
ORDER BY watched_at NULLS FIRST, upstream, repository;

-- name: RepositoryDue :one
SELECT EXISTS (
    SELECT 1 FROM repositories
    WHERE upstream = $1 AND repository = $2 AND (watched_at IS NULL OR watched_at <= now() - interval '1 hour')
);

-- name: InsertWatchedTags :exec
-- Tags of the first listing are the baseline.
INSERT INTO watched_tags (upstream, repository, tag, baseline)
SELECT repositories.upstream, repositories.repository, listed.tag, NOT EXISTS (
    SELECT 1 FROM watched_tags AS known WHERE known.upstream = repositories.upstream AND known.repository = repositories.repository
)
FROM repositories CROSS JOIN unnest(sqlc.arg(tags)::text[]) AS listed(tag)
WHERE repositories.upstream = $1 AND repositories.repository = $2
ON CONFLICT DO NOTHING;

-- name: DeleteGoneTags :exec
DELETE FROM watched_tags WHERE upstream = $1 AND repository = $2
    AND NOT EXISTS (SELECT 1 FROM unnest(sqlc.arg(tags)::text[]) AS listed(tag) WHERE listed.tag = watched_tags.tag);

-- name: TagsToCheck :many
-- New tags first, then those clients ask for, then those not checked for the
-- longest time. What a server that died checked a moment ago is left out. The
-- order is random otherwise, so tags that always fail do not block the rest.
SELECT watched_tags.tag FROM watched_tags
LEFT JOIN tag_checks USING (upstream, repository, tag)
WHERE watched_tags.upstream = $1 AND watched_tags.repository = $2 AND (watched_tags.checked_at IS NULL OR watched_tags.checked_at <= now() - interval '30 minutes')
ORDER BY watched_tags.checked_at IS NULL AND NOT watched_tags.baseline DESC, tag_checks.tag IS NOT NULL DESC, watched_tags.checked_at NULLS FIRST, random()
LIMIT sqlc.arg(most);

-- name: TagChecked :exec
UPDATE watched_tags SET checked_at = now() WHERE upstream = $1 AND repository = $2 AND tag = $3;

-- name: RepositoryWatched :exec
UPDATE repositories SET watched_at = now(), succeeded_at = CASE WHEN sqlc.arg(succeeded)::boolean THEN now() ELSE succeeded_at END
WHERE upstream = $1 AND repository = $2;

-- name: TagWatchAge :one
-- Seconds since a listing last worked, or since there has been something to
-- list. 0 when there is nothing.
SELECT coalesce(extract(epoch FROM now() - coalesce(max(succeeded_at), min(added_at))), 0)::float8 AS seconds
FROM repositories WHERE used_at >= now() - interval '30 days';
