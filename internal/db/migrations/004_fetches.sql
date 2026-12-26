-- One row per item that is being fetched from an upstream, or whose fetch
-- failed a short while ago. A fetch that worked leaves no row.
CREATE TABLE fetches (
    upstream   text NOT NULL,
    repository text NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('manifest', 'blob')),
    -- A tag or a digest.
    reference  text NOT NULL,
    -- Names one claim. Every claim gets a new number, so a server that was
    -- paused can no longer act on a claim another server has taken over.
    fence      bigint NOT NULL GENERATED ALWAYS AS IDENTITY UNIQUE,
    -- Null while a server is fetching.
    failure    text CHECK (failure IN ('not_found', 'denied', 'timeout', 'failed')),
    -- When the claim ends unless it is renewed, or how long the failure is
    -- remembered. After that anyone may claim the item.
    until      timestamptz NOT NULL,
    PRIMARY KEY (upstream, repository, kind, reference)
);

CREATE INDEX fetches_until ON fetches (until);

-- Upstreams that asked larder to stay away, and until when.
CREATE TABLE pauses (
    upstream text PRIMARY KEY,
    until    timestamptz NOT NULL
);

-- What a tag pointed to when the upstream was last asked.
CREATE TABLE tags (
    upstream   text NOT NULL,
    repository text NOT NULL,
    tag        text NOT NULL,
    digest     text NOT NULL,
    checked_at timestamptz NOT NULL,
    data_key   bigint NOT NULL REFERENCES data_keys (id),
    -- Of the names and the digest, under a key derived from data_key. Without
    -- it, someone who can write to the database could point a tag at any other
    -- image of its repository.
    mac        bytea NOT NULL CHECK (length(mac) = 32),
    PRIMARY KEY (upstream, repository, tag)
);
