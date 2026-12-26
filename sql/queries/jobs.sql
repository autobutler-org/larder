-- name: CreateBackupJob :exec
INSERT INTO jobs (name) VALUES ('backup') ON CONFLICT DO NOTHING;

-- name: ClaimBackup :one
-- Returns no row while another claim runs, or before the job is due unless it
-- is forced. Every time in this file is the database's.
UPDATE jobs SET fence = fence + 1, until = clock_timestamp() + make_interval(secs => sqlc.arg(seconds)::float8)
WHERE name = 'backup' AND until <= clock_timestamp() AND (sqlc.arg(force)::boolean OR due_at <= clock_timestamp())
RETURNING fence;

-- name: RenewBackup :execrows
UPDATE jobs SET until = clock_timestamp() + make_interval(secs => sqlc.arg(seconds)::float8)
WHERE name = 'backup' AND fence = $1 AND until > clock_timestamp();

-- name: EndBackup :execrows
-- Gives the job up until it is due again.
UPDATE jobs SET until = clock_timestamp(), due_at = clock_timestamp() + make_interval(secs => sqlc.arg(seconds)::float8),
    succeeded_at = CASE WHEN sqlc.arg(succeeded)::boolean THEN clock_timestamp() ELSE succeeded_at END
WHERE name = 'backup' AND fence = $1 AND until > clock_timestamp();

-- name: BackupAge :one
-- Counts from the first time a server knew of the job until it succeeds.
SELECT extract(epoch FROM clock_timestamp() - succeeded_at)::float8 AS seconds FROM jobs WHERE name = 'backup';

-- name: HoldCleanup :exec
-- Keeps unknown objects until someone allows larder to delete them.
UPDATE jobs SET hold_until = 'infinity' WHERE name = 'sweep';

-- name: AllowCleanup :execrows
UPDATE jobs SET hold_until = now() WHERE name = 'sweep' AND hold_until > now();
