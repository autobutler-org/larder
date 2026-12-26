-- name: AnnounceServer :exec
INSERT INTO servers (id, config, root_keys, seen_at) VALUES ($1, $2, $3, now())
ON CONFLICT (id) DO UPDATE SET config = excluded.config, root_keys = excluded.root_keys, seen_at = excluded.seen_at;

-- name: RunningServers :many
-- Servers that said so within a minute, which is four times as long as they wait.
SELECT id, config, root_keys FROM servers WHERE seen_at > now() - interval '1 minute' ORDER BY id;

-- name: CountConfigs :one
SELECT count(DISTINCT config) FROM servers WHERE seen_at > now() - interval '1 minute';

-- name: RemoveServer :exec
DELETE FROM servers WHERE id = $1;

-- name: RemoveDeadServers :exec
DELETE FROM servers WHERE seen_at < now() - interval '1 day';
