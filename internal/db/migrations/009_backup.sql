-- Work that one server at a time does on a schedule. A server that takes a job
-- holds it until the claim runs out, and renews it while it works.
CREATE TABLE jobs (
    name            text PRIMARY KEY,
    -- Names one claim, as in fetches.
    fence           bigint NOT NULL DEFAULT 0,
    -- When the claim ends, or null when no server has the job.
    until           timestamptz,
    due_at          timestamptz NOT NULL DEFAULT now(),
    last_success_at timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now()
);

-- The folder of the backup bucket this database writes to. It is not part of a
-- backup, so a restored database starts a folder of its own and never deletes
-- what it was restored from.
CREATE TABLE backup_sets (
    id         text PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Objects in the backup bucket that the latest snapshot no longer names, and
-- since when. They are deleted once no kept snapshot can name them.
CREATE TABLE backup_drops (
    name  text PRIMARY KEY,
    since timestamptz NOT NULL DEFAULT now()
);

-- While there is a row, larder must not delete objects from the bucket only
-- because no row names them: the database may be older than the bucket.
CREATE TABLE cleanup_holds (
    reason text PRIMARY KEY,
    since  timestamptz NOT NULL DEFAULT now()
);

-- Which root keys each server accepts, by the hash of their public halves. The
-- first one encrypts. Empty for a server of an older release.
ALTER TABLE servers ADD COLUMN root_keys text[] NOT NULL DEFAULT '{}';

-- An object is 'replaced' once its content was encrypted again to a new data
-- key. The object stays for a while, since a client may be reading it.
ALTER TABLE objects ADD COLUMN replaced_at timestamptz;
ALTER TABLE objects
    DROP CONSTRAINT objects_state_check,
    ADD CONSTRAINT objects_state_check CHECK (state IN ('writing', 'segment', 'ready', 'replaced')),
    ADD CONSTRAINT objects_replaced_check CHECK ((state = 'replaced') = (replaced_at IS NOT NULL));

CREATE INDEX objects_replaced ON objects (replaced_at) WHERE state = 'replaced';
