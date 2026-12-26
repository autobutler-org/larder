-- When larder learned that a digest exists other than by reading its manifest:
-- the tag watch saw a tag point to it, or Docker Hub said when it was pushed.
-- An age counts from this or from manifests.first_seen, whichever is earlier.
CREATE TABLE sightings (
    upstream   text NOT NULL,
    repository text NOT NULL,
    digest     text NOT NULL,
    seen_at    timestamptz NOT NULL,
    data_key   bigint NOT NULL REFERENCES data_keys (id),
    -- Of the whole row, as in manifests.
    mac        bytea NOT NULL CHECK (length(mac) = 32),
    PRIMARY KEY (upstream, repository, digest)
);

-- The upstream repositories in use, whose tags larder watches. This table and
-- the next only say what to ask an upstream next, so they have no mac: someone
-- who can write to them can start a clock late, and never early.
CREATE TABLE repositories (
    upstream     text NOT NULL,
    repository   text NOT NULL,
    added_at     timestamptz NOT NULL DEFAULT now(),
    -- When a client last asked for a manifest, give or take a day.
    used_at      timestamptz NOT NULL DEFAULT now(),
    -- When its tags were last listed, and when that last worked.
    watched_at   timestamptz,
    succeeded_at timestamptz,
    PRIMARY KEY (upstream, repository)
);

-- The tags of the last listing.
CREATE TABLE watched_tags (
    upstream   text NOT NULL,
    repository text NOT NULL,
    tag        text NOT NULL,
    -- Whether it was there on the first listing, so nobody knows how new it is.
    baseline   boolean NOT NULL,
    -- When the watch last asked what it points to.
    checked_at timestamptz,
    PRIMARY KEY (upstream, repository, tag),
    FOREIGN KEY (upstream, repository) REFERENCES repositories ON DELETE CASCADE
);

-- A server claims the listing of a repository as it claims a fetch.
ALTER TABLE fetches DROP CONSTRAINT fetches_kind_check;
ALTER TABLE fetches ADD CONSTRAINT fetches_kind_check CHECK (kind IN ('manifest', 'blob', 'tags'));
