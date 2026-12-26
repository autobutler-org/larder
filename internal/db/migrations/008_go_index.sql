-- What the public Go index says about versions younger than the minimum age:
-- when the module mirror first had each one. A version that is not here is
-- older than go_index_state.since, or was not in the mirror at .until.
CREATE TABLE go_index (
    module    text NOT NULL,
    version   text NOT NULL,
    -- By the index's clock.
    cached_at timestamptz NOT NULL,
    data_key  bigint NOT NULL REFERENCES data_keys (id),
    -- Of the whole row, under a key derived from the data key.
    mac       bytea NOT NULL CHECK (length(mac) = 32),
    PRIMARY KEY (module, version)
);

CREATE INDEX go_index_cached_at ON go_index (cached_at);

-- The one row that says which part of the index go_index holds. It changes in
-- the transaction that adds the entries.
CREATE TABLE go_index_state (
    one          boolean PRIMARY KEY DEFAULT true CHECK (one),
    since        timestamptz NOT NULL,
    until        timestamptz NOT NULL,
    -- Whether the index was read to its end since the row was last started over.
    ready        boolean NOT NULL,
    data_key     bigint NOT NULL REFERENCES data_keys (id),
    -- Of the columns above.
    mac          bytea NOT NULL CHECK (length(mac) = 32),
    -- When the index was last read to its end, or the row was made. Only for
    -- the metric, so mac does not cover it.
    succeeded_at timestamptz NOT NULL DEFAULT now()
);

-- Every version the module mirror gave larder an .info file for, so it was in
-- the mirror by first_seen.
CREATE TABLE go_versions (
    module       text NOT NULL,
    version      text NOT NULL,
    -- By this database's clock.
    first_seen   timestamptz NOT NULL,
    -- The time in the .info file, which the author controls.
    committed_at timestamptz NOT NULL,
    data_key     bigint NOT NULL REFERENCES data_keys (id),
    mac          bytea NOT NULL CHECK (length(mac) = 32),
    PRIMARY KEY (module, version)
);
