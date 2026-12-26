-- Every manifest larder has seen, per repository: one repository's clock must
-- not tell its readers what another one holds. There is no row for a layer,
-- which is released with the manifests that name it.
CREATE TABLE manifests (
    upstream   text NOT NULL,
    repository text NOT NULL,
    digest     text NOT NULL,
    -- By this database's clock. The row's writer passes it, because mac covers it.
    first_seen timestamptz NOT NULL,
    -- The digests it names: layers and a config, or the manifests of an index.
    children   text[] NOT NULL,
    -- The image a signature or an attestation describes, or empty.
    subject    text NOT NULL,
    data_key   bigint NOT NULL REFERENCES data_keys (id),
    -- Of the whole row, under a key derived from the data key. Without it,
    -- someone who can write to the database could make a release look old.
    mac        bytea NOT NULL CHECK (length(mac) = 32),
    PRIMARY KEY (upstream, repository, digest)
);

CREATE INDEX manifests_children ON manifests USING gin (children);

-- Every digest a tag was seen to point to, and when it last started to.
CREATE TABLE tags (
    upstream   text NOT NULL,
    repository text NOT NULL,
    tag        text NOT NULL,
    digest     text NOT NULL,
    pointed_at timestamptz NOT NULL,
    data_key   bigint NOT NULL REFERENCES data_keys (id),
    mac        bytea NOT NULL CHECK (length(mac) = 32),
    PRIMARY KEY (upstream, repository, tag, digest)
);

-- The servers that run, and a hash of the configuration each one uses.
CREATE TABLE servers (
    id      text PRIMARY KEY,
    config  text NOT NULL,
    seen_at timestamptz NOT NULL
);
