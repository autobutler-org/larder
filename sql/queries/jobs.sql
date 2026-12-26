-- name: CreateJob :exec
INSERT INTO jobs (name) VALUES ($1) ON CONFLICT DO NOTHING;

-- name: ClaimJob :one
-- Returns no row while another claim runs, or before the job is due unless it
-- is forced. Every time in this file is the database's.
UPDATE jobs SET fence = fence + 1, until = clock_timestamp() + make_interval(secs => sqlc.arg(seconds)::float8)
WHERE name = sqlc.arg(name) AND (until IS NULL OR until <= clock_timestamp()) AND (sqlc.arg(force)::boolean OR due_at <= clock_timestamp())
RETURNING fence;

-- name: RenewJob :execrows
UPDATE jobs SET until = clock_timestamp() + make_interval(secs => sqlc.arg(seconds)::float8)
WHERE name = $1 AND fence = $2 AND until > clock_timestamp();

-- name: EndJob :execrows
-- Gives the job up until it is due again.
UPDATE jobs SET until = NULL, due_at = clock_timestamp() + make_interval(secs => sqlc.arg(seconds)::float8),
    last_success_at = CASE WHEN sqlc.arg(succeeded)::boolean THEN clock_timestamp() ELSE last_success_at END
WHERE name = $1 AND fence = $2 AND until > clock_timestamp();

-- name: JobAge :one
-- Counts from the first time a server knew of the job until it succeeds.
SELECT extract(epoch FROM clock_timestamp() - coalesce(last_success_at, created_at))::float8 AS seconds FROM jobs WHERE name = $1;

-- name: HoldCleanup :exec
INSERT INTO cleanup_holds (reason) VALUES ($1) ON CONFLICT DO NOTHING;

-- name: CleanupHeld :one
SELECT EXISTS (SELECT 1 FROM cleanup_holds);

-- name: AllowCleanup :execrows
DELETE FROM cleanup_holds;
