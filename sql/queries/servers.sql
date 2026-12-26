-- name: AnnounceServer :exec
INSERT INTO servers (id, config, seen_at) VALUES ($1, $2, now())
ON CONFLICT (id) DO UPDATE SET config = excluded.config, seen_at = excluded.seen_at;

-- name: RunningServers :many
-- Servers that said so within a minute, which is four times as long as they wait.
SELECT id, config FROM servers WHERE seen_at > now() - interval '1 minute' ORDER BY id;

-- name: CountConfigs :one
SELECT count(DISTINCT config) FROM servers WHERE seen_at > now() - interval '1 minute';

-- name: RemoveServer :exec
DELETE FROM servers WHERE id = $1;

-- name: RemoveDeadServers :exec
DELETE FROM servers WHERE seen_at < now() - interval '1 day';
