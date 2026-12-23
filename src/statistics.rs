//! How much is indexed, as totals over time, and nothing about any one
//! account, server or search.

use serde_json::{Value, json};
use sqlx::PgPool;

/// The accounts a search can find, which are those
/// [`crate::search::accounts`] would show, and the servers they are on.
const COUNT: &str = "SELECT count(*) AS accounts, count(DISTINCT host) AS servers
    FROM accounts WHERE checked_at > now() - interval '7 days'";

/// Counts, unless that was done in the last five minutes, and drops the counts
/// of more than a year ago. Called every minute.
pub async fn record(db: &PgPool) -> sqlx::Result<()> {
    sqlx::query(&format!(
        "INSERT INTO totals (accounts, servers)
         SELECT c.accounts, c.servers FROM ({COUNT}) c
          WHERE NOT EXISTS (
                SELECT 1 FROM totals WHERE at > now() - interval '4 minutes 30 seconds')
         ON CONFLICT DO NOTHING"
    ))
    .execute(db)
    .await?;
    sqlx::query("DELETE FROM totals WHERE at < now() - interval '1 year'")
        .execute(db)
        .await?;
    Ok(())
}

/// The totals now, with the last thirty days' in some 200 steps at most:
/// `history` holds `[seconds since 1970, accounts, servers]`, the oldest
/// first and now last. `week` holds how much `accounts` and `servers` changed
/// since the count of a week ago, or is null until there is one; it is a
/// change of the totals, as no account says when it was first seen, and so
/// falls when more accounts stop being listed than are found.
/// `posts` counts the posts kept of those accounts, and
/// `postsByDay` holds `[date, posts]` for the thirty days in `time_zone` that
/// end with today, by when they were published.
pub async fn read(db: &PgPool, time_zone: &str) -> sqlx::Result<Value> {
    let (accounts, servers, at): (i64, i64, i64) = sqlx::query_as(&format!(
        "SELECT c.accounts, c.servers, extract(epoch FROM now())::bigint FROM ({COUNT}) c"
    ))
    .fetch_one(db)
    .await?;
    let searching: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM servers s JOIN server_capabilities c ON c.server_id = s.id
          WHERE s.admitted AND c.capability = 'account_search'",
    )
    .fetch_one(db)
    .await?;
    let mut history: Vec<(i64, i64, i64)> = sqlx::query_as(
        "WITH recent AS (SELECT * FROM totals WHERE at > now() - interval '30 days'),
              step AS (SELECT min(at) AS start,
                              GREATEST(interval '5 minutes', (now() - min(at)) / 200) AS width
                         FROM recent)
         SELECT DISTINCT ON (date_bin(width, at, start))
                extract(epoch FROM at)::bigint, accounts, servers
           FROM recent, step ORDER BY date_bin(width, at, start), at DESC",
    )
    .fetch_all(db)
    .await?;
    let week_ago: Option<(i64, i64)> = sqlx::query_as(
        "SELECT accounts, servers FROM totals WHERE at <= now() - interval '7 days'
          ORDER BY at DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await?;
    history.push((at, accounts, servers));
    let posts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM posts p JOIN accounts a ON a.id = p.account_id
          WHERE a.checked_at > now() - interval '7 days'",
    )
    .fetch_one(db)
    .await?;
    let posts_by_day: Vec<(String, i64)> = sqlx::query_as(
        "WITH published AS (
             SELECT (p.published_at AT TIME ZONE $1)::date AS day, count(*) AS posts
               FROM posts p JOIN accounts a ON a.id = p.account_id
              WHERE a.checked_at > now() - interval '7 days' GROUP BY 1)
         SELECT to_char(today - ago, 'YYYY-MM-DD'), COALESCE(posts, 0)
           FROM (SELECT (now() AT TIME ZONE $1)::date AS today) t,
                generate_series(0, 29) ago
           LEFT JOIN published ON day = (now() AT TIME ZONE $1)::date - ago
          ORDER BY ago DESC",
    )
    .bind(time_zone)
    .fetch_all(db)
    .await?;
    Ok(json!({
        "accounts": accounts,
        "servers": servers,
        "posts": posts,
        "postsByDay": posts_by_day,
        "searchingServers": searching,
        "history": history,
        "week": week_ago.map(|(a, s)| json!({ "accounts": accounts - a, "servers": servers - s })),
    }))
}
