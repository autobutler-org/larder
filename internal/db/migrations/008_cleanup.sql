-- Whether a hosted repository ever had the object. A snapshot of the database
-- may still name it then, so it is kept for longer after its removal.
ALTER TABLE objects ADD COLUMN hosted boolean NOT NULL DEFAULT false;
UPDATE objects SET hosted = true WHERE EXISTS (SELECT 1 FROM contents WHERE contents.object = objects.name AND contents.upstream = '');

-- When a client last asked for it or pushed it, give or take ten minutes. The
-- least recently used is evicted first, and a pushed blob that no manifest
-- names yet is kept for a day from here.
ALTER TABLE contents ADD COLUMN used_at timestamptz NOT NULL DEFAULT now();

-- The blobs a hosted manifest names. Null means that nobody has looked, because
-- an older larder stored it. No blob of its repository is removed until then.
-- Not signed: someone who can write here can delete the rows anyway.
ALTER TABLE contents ADD COLUMN needs text[];
CREATE INDEX contents_needs ON contents USING gin (needs) WHERE upstream = '' AND kind = 'manifest';

-- Writes that may be abandoned, whether or not they have a multipart upload.
DROP INDEX objects_uploads;
CREATE INDEX objects_writing ON objects (coalesce(upload_seen_at, created_at)) WHERE state = 'writing';

-- Objects nothing uses any more. They leave the table objects, so nothing can
-- refer to them again, and stay in the bucket until running downloads ended.
CREATE TABLE removed_objects (
    name         text PRIMARY KEY,
    size         bigint NOT NULL,
    hosted       boolean NOT NULL,
    delete_after timestamptz NOT NULL
);

CREATE INDEX removed_objects_due ON removed_objects (delete_after);

-- Objects that are in the bucket and that no row names.
CREATE TABLE unknown_objects (
    name       text PRIMARY KEY,
    -- Encrypted bytes.
    size       bigint NOT NULL,
    noticed_at timestamptz NOT NULL DEFAULT now(),
    -- When a listing of the bucket last had it.
    seen_at    timestamptz NOT NULL DEFAULT now()
);

-- Random names that larder wrote to one object of the bucket, each after it
-- was recorded here. A bucket that has another one was last used with another
-- database, or with a later state of this one, which was then restored.
CREATE TABLE bucket_turns (
    name       text PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Work that one server at a time does.
CREATE TABLE jobs (
    name         text PRIMARY KEY,
    -- Nobody starts it before this: it is running, or was done a moment ago.
    until        timestamptz NOT NULL DEFAULT now(),
    succeeded_at timestamptz NOT NULL DEFAULT now(),
    -- No unknown object is deleted before this. Used by the sweep only.
    hold_until   timestamptz NOT NULL DEFAULT now()
);

INSERT INTO jobs (name) VALUES ('cleanup'), ('sweep');
