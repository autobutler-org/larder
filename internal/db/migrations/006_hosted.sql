-- An object is also in state 'segment': one part of an unfinished upload,
-- stored whole. Its digest is that of its own bytes. A segment that turns out
-- to be the whole blob becomes 'ready' as it is.
ALTER TABLE objects
    DROP CONSTRAINT objects_state_check,
    DROP CONSTRAINT objects_check,
    DROP CONSTRAINT objects_check1,
    DROP CONSTRAINT objects_check2,
    ADD CONSTRAINT objects_state_check CHECK (state IN ('writing', 'segment', 'ready')),
    ADD CONSTRAINT objects_size_check CHECK ((state <> 'writing') = (size IS NOT NULL)),
    ADD CONSTRAINT objects_header_check CHECK ((state <> 'writing') = (header_sha256 IS NOT NULL) AND length(header_sha256) = 32),
    ADD CONSTRAINT objects_mac_check CHECK ((state <> 'writing') = (mac IS NOT NULL) AND length(mac) = 32);

COMMENT ON COLUMN objects.digest IS 'The digest wanted, or empty while a segment is written. Checked unless the state is writing.';
COMMENT ON COLUMN contents.upstream IS 'Empty for a hosted repository, whose whole name is in repository.';

-- Uploads clients have begun and not finished. Each request of one may reach
-- another server.
CREATE TABLE uploads (
    id         text PRIMARY KEY,
    repository text NOT NULL,
    -- Bytes received, which is where the next segment starts.
    size       bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE upload_segments (
    upload text NOT NULL REFERENCES uploads (id) ON DELETE CASCADE,
    start  bigint NOT NULL,
    object text NOT NULL REFERENCES objects (name) ON DELETE CASCADE,
    -- Of the repository and the whole row, under a key derived from the
    -- object's data key. Without it, someone who can write to the database
    -- could finish another repository's upload as their own.
    mac    bytea NOT NULL CHECK (length(mac) = 32),
    PRIMARY KEY (upload, start)
);

CREATE INDEX upload_segments_object ON upload_segments (object);

-- Tags of hosted repositories. A tag goes when its manifest does.
CREATE TABLE hosted_tags (
    repository text NOT NULL,
    -- In byte order, whatever the database's locale.
    tag        text COLLATE "C" NOT NULL,
    digest     text NOT NULL,
    -- Of the whole row, under a key derived from the data key of the
    -- manifest's object.
    mac        bytea NOT NULL CHECK (length(mac) = 32),
    updated_at timestamptz NOT NULL DEFAULT now(),
    upstream   text NOT NULL DEFAULT '' CHECK (upstream = ''),
    kind       text NOT NULL DEFAULT 'manifest' CHECK (kind = 'manifest'),
    PRIMARY KEY (repository, tag),
    FOREIGN KEY (upstream, repository, kind, digest) REFERENCES contents ON DELETE CASCADE
);

CREATE INDEX hosted_tags_manifest ON hosted_tags (repository, digest);

-- Which hosted manifests say they are about another one, their subject. The
-- manifest itself is read and asked again before this is believed.
CREATE TABLE hosted_referrers (
    repository text NOT NULL,
    subject    text NOT NULL,
    digest     text NOT NULL,
    upstream   text NOT NULL DEFAULT '' CHECK (upstream = ''),
    kind       text NOT NULL DEFAULT 'manifest' CHECK (kind = 'manifest'),
    PRIMARY KEY (repository, subject, digest),
    FOREIGN KEY (upstream, repository, kind, digest) REFERENCES contents ON DELETE CASCADE
);

CREATE INDEX hosted_referrers_manifest ON hosted_referrers (repository, digest);
