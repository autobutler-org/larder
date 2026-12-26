-- The multipart upload that writes an object, so that any server can abort it
-- after its own was killed. The time is when its last part arrived, by this
-- database's clock.
ALTER TABLE objects ADD COLUMN upload_id text;
ALTER TABLE objects ADD COLUMN upload_seen_at timestamptz
    CHECK ((upload_id IS NULL) = (upload_seen_at IS NULL));

CREATE INDEX objects_uploads ON objects (upload_seen_at) WHERE state = 'writing' AND upload_id IS NOT NULL;
