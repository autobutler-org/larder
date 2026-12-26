-- One row per object in the bucket. The row is inserted in state 'writing'
-- before the upload starts, so it names whatever a killed server left behind.
-- It becomes 'ready' once the whole object is stored and its digest matched.
-- Only ready objects may be served.
CREATE TABLE objects (
    -- Random, and says nothing about the content.
    name       text PRIMARY KEY,
    state      text NOT NULL DEFAULT 'writing' CHECK (state IN ('writing', 'ready')),
    -- The digest wanted. Checked only once the state is 'ready'.
    digest     text NOT NULL,
    size       bigint CHECK ((state = 'ready') = (size IS NOT NULL)),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- One ready object per digest, and any number of writes in progress.
CREATE UNIQUE INDEX objects_ready_digest ON objects (digest) WHERE state = 'ready';

-- Which repository a ready object was fetched for. A repository serves only
-- what its own upstream gave it, even when another one holds the same bytes.
CREATE TABLE contents (
    upstream   text NOT NULL,
    repository text NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('manifest', 'blob')),
    digest     text NOT NULL,
    object     text NOT NULL REFERENCES objects (name) ON DELETE CASCADE,
    media_type text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (upstream, repository, kind, digest)
);

CREATE INDEX contents_object ON contents (object);
