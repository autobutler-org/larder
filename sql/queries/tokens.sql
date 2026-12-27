-- name: LockTokenKeys :exec
-- Held until the transaction ends, so servers that start together take turns.
SELECT pg_advisory_xact_lock(hashtextextended('larder token keys ' || current_schema(), 0));

-- name: TokenKeys :many
SELECT id, wrapped, mac, recovery_recipient FROM token_keys ORDER BY id;

-- name: CurrentTokenKey :one
SELECT id, wrapped, mac, now()::timestamptz AS now FROM token_keys ORDER BY id DESC LIMIT 1;

-- name: InsertTokenKey :exec
INSERT INTO token_keys (id, wrapped, mac, recovery_recipient) VALUES ($1, $2, $3, $4);

-- name: RewrapTokenKey :exec
UPDATE token_keys SET wrapped = $2, mac = $3, recovery_recipient = $4 WHERE id = $1;

-- name: InsertToken :exec
INSERT INTO tokens (id, name, issuer, read_access, push_access, expires_at, token_key, mac)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: FindToken :one
-- The signing key comes with the token, so no server can hold an old one.
SELECT tokens.name, tokens.issuer, tokens.read_access, tokens.push_access, tokens.expires_at, tokens.mac,
    token_keys.id AS key_id, token_keys.wrapped, token_keys.mac AS key_mac, now()::timestamptz AS now
FROM tokens
JOIN token_keys ON token_keys.id = tokens.token_key
WHERE tokens.id = $1;

-- name: ListTokens :many
SELECT id, name, issuer, read_access, push_access, expires_at FROM tokens
WHERE expires_at > now()
ORDER BY issuer, name, expires_at;

-- name: DeleteToken :execrows
DELETE FROM tokens WHERE id = $1;

-- name: DeleteExpiredTokens :exec
-- Keeps them for a day, so a login with one is reported as expired.
DELETE FROM tokens WHERE expires_at < now() - interval '1 day';
