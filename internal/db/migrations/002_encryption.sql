-- Data keys, each an age identity encrypted to the root key. The newest one
-- encrypts new objects. The older ones still open what they encrypted.
CREATE TABLE data_keys (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    wrapped            bytea NOT NULL,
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

COMMENT ON COLUMN objects.size IS 'Bytes before encryption.';
