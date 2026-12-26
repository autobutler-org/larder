-- Data keys, each an age identity encrypted to the root key. The newest one
-- encrypts new objects. The older ones still open what they encrypted.
CREATE TABLE data_keys (
    -- Chosen by larder, because mac covers it.
    id                 bigint PRIMARY KEY,
    wrapped            bytea NOT NULL,
    -- Of the purpose, id and wrapped, under a key derived from the root key.
    -- Anyone can encrypt to a public key, so this is what makes a key larder's.
    mac                bytea NOT NULL CHECK (length(mac) = 32),
    -- The public recovery key it is encrypted to as well, or empty.
    recovery_recipient text NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now()
);

-- Fails if there are objects from before encryption. No larder has any to keep.
ALTER TABLE objects ADD COLUMN data_key bigint NOT NULL REFERENCES data_keys (id);

-- The SHA-256 of the object's age header. The header holds the object's own
-- key, so this ties the row to one object: another one put in its place, also
-- one larder wrote, is refused.
ALTER TABLE objects ADD COLUMN header_sha256 bytea
    CHECK ((state = 'ready') = (header_sha256 IS NOT NULL) AND length(header_sha256) = 32);

-- Of what the row says, under a key derived from its data key.
ALTER TABLE objects ADD COLUMN mac bytea
    CHECK ((state = 'ready') = (mac IS NOT NULL) AND length(mac) = 32);

-- Of the whole row, under a key derived from the object's data key. Without it,
-- someone who can write to the database could give a repository they may read
-- the object of one they may not.
ALTER TABLE contents ADD COLUMN mac bytea NOT NULL CHECK (length(mac) = 32);

COMMENT ON COLUMN objects.size IS 'Bytes before encryption.';
