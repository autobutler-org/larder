-- name: BackupSet :one
SELECT id FROM backup_sets ORDER BY created_at DESC LIMIT 1;

-- name: InsertBackupSet :exec
INSERT INTO backup_sets (id) VALUES ($1);

-- name: HostedObjects :many
-- Everything a hosted repository needs. No upstream has it.
SELECT name FROM objects
WHERE state = 'ready' AND EXISTS (SELECT 1 FROM contents WHERE contents.object = objects.name AND contents.upstream = '')
ORDER BY name;

-- name: DropBackups :exec
INSERT INTO backup_drops (name) SELECT unnest(sqlc.arg(names)::text[]) ON CONFLICT DO NOTHING;

-- name: KeepBackups :exec
-- Forgets every drop but these.
DELETE FROM backup_drops WHERE name <> ALL (sqlc.arg(dropped)::text[]);

-- name: OldBackupDrops :many
SELECT name FROM backup_drops WHERE since < now() - make_interval(secs => sqlc.arg(seconds)::float8) ORDER BY name;
