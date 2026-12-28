//! What answers a post: the replies to it and the reposts of it.

use sqlx::PgPool;

/// How many posts of one thread are looked through, and how deep it goes.
const MAX_THREAD: i64 = 5000;
const MAX_DEPTH: i32 = 100;

/// The replies to the post at `uri`, and the replies to those, the oldest
/// first. A reply that is not indexed hides the ones below it: nothing says
/// what it answers.
///
/// Neither a reply nor its author is shown when nobody has confirmed them
/// within a week.
pub async fn replies(db: &PgPool, uri: &str, limit: i64, offset: i64) -> sqlx::Result<Vec<String>> {
    // Read no further than its limit asks, `thread` ends however long the
    // thread is, and `depth` ends one that goes round in a circle.
    sqlx::query_scalar(
        "WITH RECURSIVE thread (uri, depth) AS (
            SELECT $1::text, 0
             UNION ALL
            SELECT p.uri, t.depth + 1 FROM thread t JOIN posts p ON p.in_reply_to = t.uri
             WHERE t.depth < $5
         )
         SELECT p.uri FROM posts p JOIN accounts a ON a.id = p.account_id
          WHERE p.uri IN (SELECT uri FROM thread LIMIT $4) AND p.uri <> $1
            AND a.indexable
            AND p.checked_at > now() - interval '7 days'
            AND a.checked_at > now() - interval '7 days'
          ORDER BY p.published_at, p.uri
          LIMIT $2 OFFSET $3",
    )
    .bind(uri)
    .bind(limit)
    .bind(offset)
    .bind(MAX_THREAD)
    .bind(MAX_DEPTH)
    .fetch_all(db)
    .await
}

/// The reposts of the post at `uri`, the newest first, under the same
/// conditions.
pub async fn reposts(db: &PgPool, uri: &str, limit: i64, offset: i64) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT r.uri FROM reposts r JOIN accounts a ON a.id = r.account_id
          WHERE r.post_uri = $1
            AND a.indexable
            AND r.checked_at > now() - interval '7 days'
            AND a.checked_at > now() - interval '7 days'
          ORDER BY r.published_at DESC, r.uri
          LIMIT $2 OFFSET $3",
    )
    .bind(uri)
    .bind(limit)
    .bind(offset)
    .fetch_all(db)
    .await
}
