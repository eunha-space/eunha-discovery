-- What answers a post: the post a reply is to, and public reposts, so that a
-- server can ask for the ones it never heard of. The posts kept so far say what
-- they reply to once they are looked at again, within a week.
ALTER TABLE posts ADD COLUMN in_reply_to text;
CREATE INDEX posts_in_reply_to ON posts (in_reply_to, published_at)
    WHERE in_reply_to IS NOT NULL;

-- Kept as posts are: only while their author is `indexable`, and for as long.
CREATE TABLE reposts (
    -- The `Announce`'s own.
    uri text PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    post_uri text NOT NULL,
    published_at timestamptz NOT NULL,
    checked_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX reposts_by_post ON reposts (post_uri, published_at);
CREATE INDEX reposts_by_account ON reposts (account_id);
CREATE INDEX reposts_published_at ON reposts (published_at);
CREATE INDEX reposts_checked_at ON reposts (checked_at);
