-- A backup can take hours, so a server renews its claim until it is done. For
-- the job backup, until is when the claim ends, and due_at when the next backup
-- is due. fence names one claim, as in fetches.
ALTER TABLE jobs
    ADD COLUMN fence bigint NOT NULL DEFAULT 0,
    ADD COLUMN due_at timestamptz NOT NULL DEFAULT now();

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

-- Which root keys each server accepts, by the hash of their public halves. The
-- first one encrypts. Empty for a server of an older release.
ALTER TABLE servers ADD COLUMN root_keys text[] NOT NULL DEFAULT '{}';
