-- name: CurrentDataKey :one
SELECT id, wrapped, mac FROM data_keys ORDER BY id DESC LIMIT 1;

-- name: LockDataKeys :exec
-- Held until the transaction ends, so servers that start together take turns.
SELECT pg_advisory_xact_lock(hashtextextended('larder data keys ' || current_schema(), 0));

-- name: DataKeys :many
SELECT id, wrapped, mac, recovery_recipient FROM data_keys ORDER BY id;

-- name: InsertDataKey :exec
INSERT INTO data_keys (id, wrapped, mac, recovery_recipient) VALUES ($1, $2, $3, $4);

-- name: RewrapDataKey :exec
UPDATE data_keys SET wrapped = $2, mac = $3, recovery_recipient = $4 WHERE id = $1;
