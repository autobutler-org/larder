-- Keys that sign tokens, encrypted to the root key and signed like data keys. The newest
-- one signs. The older ones still check what they signed.
CREATE TABLE token_keys (
    id                 bigint PRIMARY KEY,
    wrapped            bytea NOT NULL,
    mac                bytea NOT NULL CHECK (length(mac) = 32),
    recovery_recipient text NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now()
);

-- One row per login. Neither the token nor a hash of it is here: mac covers
-- the token's secret and every other column but created_at, so a row that was
-- added or changed without the signing key is refused.
CREATE TABLE tokens (
    id            text PRIMARY KEY,
    -- Who it is for: a name given to larder token create, or the subject an
    -- issuer vouched for.
    name          text NOT NULL,
    -- The issuer's name in the configuration, or empty for a static token.
    issuer        text NOT NULL,
    read_access   text[] NOT NULL,
    push_access   text[] NOT NULL,
    expires_at    timestamptz NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    token_key     bigint NOT NULL REFERENCES token_keys (id),
    mac           bytea NOT NULL CHECK (length(mac) = 32)
);

CREATE INDEX tokens_expires_at ON tokens (expires_at);
