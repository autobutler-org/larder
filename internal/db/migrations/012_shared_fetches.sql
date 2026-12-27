-- What the servers can already read of a blob while one of them fetches it. The
-- object it is written to cannot be read before it is complete, so each part
-- that is stored is in the bucket under a name of its own as well, until then.
ALTER TABLE fetches ADD COLUMN object text;
-- Bytes before encryption, or -1 when the upstream did not say.
ALTER TABLE fetches ADD COLUMN size bigint;
-- As in objects.
ALTER TABLE fetches ADD COLUMN header_sha256 bytea;
-- Of the item, object, size and header_sha256, under a key derived from the
-- object's data key.
ALTER TABLE fetches ADD COLUMN mac bytea;
-- How many parts are there.
ALTER TABLE fetches ADD COLUMN parts integer NOT NULL DEFAULT 0;
ALTER TABLE fetches ADD CHECK (num_nulls(object, size, header_sha256, mac) IN (0, 4));
