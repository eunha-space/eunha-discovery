-- What a post says, folded for searching (lower case, NFKC), as its author
-- lets posts be searched. The posts kept so far are
-- fetched again for it, and servers are asked for the older ones now kept.
ALTER TABLE posts ADD COLUMN text_key text NOT NULL DEFAULT '';
CREATE INDEX posts_text_trgm ON posts USING gin (text_key gin_trgm_ops);
UPDATE posts SET checked_at = LEAST(checked_at, now() - interval '6 days 1 hour');
DELETE FROM backfills WHERE category = 'content';
UPDATE servers SET sharing_due_at = now()
 WHERE id IN (SELECT server_id FROM server_capabilities WHERE capability = 'data_sharing');
