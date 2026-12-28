//! What to fetch, and the workers that fetch it.

use std::time::Duration;

use sqlx::PgPool;
use url::Url;

use crate::App;
use crate::object::{self, Object};
use crate::outbound::{Fetched, host_of};

/// After how many failures an object is given up on, and its entry removed:
/// with the waits between them, some two days.
const MAX_ATTEMPTS: i32 = 8;
/// How long posts and reposts are kept, from when they were published.
pub const POST_WINDOW_DAYS: i32 = 365;

#[derive(Clone, Copy, PartialEq)]
pub enum Priority {
    Change = 0,
    New = 1,
    Recheck = 2,
    Backfill = 3,
}

/// The URIs the provider would fetch, with their hosts, sorted so that
/// concurrent announcements lock rows in one order.
fn fetchable(app: &App, uris: &[String]) -> (Vec<String>, Vec<String>) {
    let mut found: Vec<(String, String)> = uris
        .iter()
        .filter(|uri| uri.len() <= 2048 && !uri.contains(|c: char| c.is_control() || c == ' '))
        .filter_map(|uri| Some((uri, Url::parse(uri).ok()?)))
        .filter(|(_, url)| app.outbound.accepts(url))
        // As announced, since that is what the object's `id` has to be.
        .map(|(uri, url)| (uri.clone(), host_of(&url)))
        .collect();
    found.sort();
    found.dedup();
    found.into_iter().unzip()
}

async fn know_hosts(tx: &mut sqlx::PgConnection, hosts: &[String]) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO hosts (host) SELECT DISTINCT h FROM unnest($1::text[]) h ORDER BY h
         ON CONFLICT DO NOTHING",
    )
    .bind(hosts)
    .execute(tx)
    .await?;
    Ok(())
}

/// Queues what is not known yet. A URI known or queued already, from
/// whichever server, is left at that.
pub async fn discover(app: &App, uris: &[String], priority: Priority) -> anyhow::Result<()> {
    let (uris, hosts) = fetchable(app, uris);
    let mut tx = app.db.begin().await?;
    know_hosts(&mut tx, &hosts).await?;
    sqlx::query(
        "INSERT INTO fetch_queue (uri, host, priority)
         SELECT u.uri, u.host, $3 FROM unnest($1::text[], $2::text[]) u(uri, host)
          WHERE NOT EXISTS (SELECT 1 FROM accounts a WHERE a.uri = u.uri)
            AND NOT EXISTS (SELECT 1 FROM posts p WHERE p.uri = u.uri)
            AND NOT EXISTS (SELECT 1 FROM reposts r WHERE r.uri = u.uri)
          ORDER BY u.uri
         ON CONFLICT (uri) DO UPDATE
            SET priority = LEAST(fetch_queue.priority, EXCLUDED.priority)",
    )
    .bind(&uris)
    .bind(&hosts)
    .bind(priority as i16)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Queues what a server says has changed, ahead of everything else: the
/// change may be that its owner no longer wants to be found. The other
/// servers announcing the same change within seconds cost one more fetch
/// between them, not one each.
pub async fn changed(app: &App, uris: &[String]) -> anyhow::Result<()> {
    let (uris, hosts) = fetchable(app, uris);
    let mut tx = app.db.begin().await?;
    know_hosts(&mut tx, &hosts).await?;
    sqlx::query(
        "INSERT INTO fetch_queue (uri, host, priority, due_at)
         SELECT u.uri, u.host, 0, GREATEST(now(), COALESCE(a.checked_at, p.checked_at,
                                                           r.checked_at)
                                                  + interval '10 seconds')
           FROM unnest($1::text[], $2::text[]) u(uri, host)
           LEFT JOIN accounts a ON a.uri = u.uri
           LEFT JOIN posts p ON p.uri = u.uri
           LEFT JOIN reposts r ON r.uri = u.uri
          ORDER BY u.uri
         ON CONFLICT (uri) DO UPDATE
            SET priority = 0, due_at = EXCLUDED.due_at, attempts = 0,
                generation = nextval('fetch_generation')",
    )
    .bind(&uris)
    .bind(&hosts)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Forgets what a server says is gone, at once, and whatever fetch of it is
/// under way. A server other than the account's own may have dropped only its
/// copy, so its word is checked with the origin an hour later.
pub async fn deleted(app: &App, uris: &[String], announced_by: &str) -> anyhow::Result<()> {
    let (uris, _) = fetchable(app, uris);
    let mut tx = app.db.begin().await?;
    sqlx::query("DELETE FROM fetch_queue WHERE uri = ANY($1)")
        .bind(&uris)
        .execute(&mut *tx)
        .await?;
    for forget in [
        "DELETE FROM posts WHERE uri = ANY($1)",
        "DELETE FROM reposts WHERE uri = ANY($1)",
    ] {
        sqlx::query(forget).bind(&uris).execute(&mut *tx).await?;
    }
    let gone: Vec<(String, String)> =
        sqlx::query_as("DELETE FROM accounts WHERE uri = ANY($1) RETURNING uri, host")
            .bind(&uris)
            .fetch_all(&mut *tx)
            .await?;
    for (uri, host) in gone.iter().filter(|(_, host)| host != announced_by) {
        know_hosts(&mut tx, std::slice::from_ref(host)).await?;
        sqlx::query(
            "INSERT INTO fetch_queue (uri, host, priority, due_at)
             VALUES ($1, $2, 2, now() + interval '1 hour') ON CONFLICT DO NOTHING",
        )
        .bind(uri)
        .bind(host)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct Claim {
    uri: String,
    host: String,
    generation: i64,
    attempts: i32,
    awaits: Option<String>,
}

/// Takes the most pressing fetch from a host that may be asked now, and holds
/// the host until [`release`], or longer than a fetch can take.
async fn claim(app: &App) -> sqlx::Result<Option<Claim>> {
    let mut tx = app.db.begin().await?;
    // Locking the host keeps two workers from asking it at once. `queued` steps
    // through the index from one host to the next, since nearly every host known
    // has nothing queued, and idle workers ask this all the time.
    let claimed: Option<Claim> = sqlx::query_as(
        "WITH RECURSIVE queued AS (
            (SELECT host FROM fetch_queue ORDER BY host LIMIT 1)
            UNION ALL
            SELECT (SELECT f.host FROM fetch_queue f WHERE f.host > queued.host
                     ORDER BY f.host LIMIT 1)
              FROM queued WHERE queued.host IS NOT NULL
         )
         SELECT q.uri, q.host, q.generation, q.attempts, q.awaits
           FROM queued JOIN hosts h ON h.host = queued.host
          CROSS JOIN LATERAL (
                SELECT uri, host, priority, generation, attempts, awaits, due_at
                  FROM fetch_queue f WHERE f.host = h.host AND f.due_at <= now()
                 ORDER BY f.priority, f.due_at LIMIT 1) q
          WHERE h.not_before <= now()
          ORDER BY q.priority, q.due_at LIMIT 1 FOR UPDATE OF h SKIP LOCKED",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(claim) = claimed else {
        return Ok(None);
    };
    sqlx::query("UPDATE hosts SET not_before = now() + interval '1 minute' WHERE host = $1")
        .bind(&claim.host)
        .execute(&mut *tx)
        .await?;
    // For five minutes no other worker takes it. No row is there when it was
    // changed or deleted since it was read; whoever did that queued it anew.
    let leased = sqlx::query(
        "UPDATE fetch_queue SET due_at = now() + interval '5 minutes', attempts = attempts + 1
          WHERE uri = $1 AND generation = $2",
    )
    .bind(&claim.uri)
    .bind(claim.generation)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok((leased == 1).then_some(claim))
}

/// Lets the host be asked again after a moment. `answered`: it was reached,
/// so its failures are over.
async fn release(app: &App, host: &str, answered: bool) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE hosts SET not_before = now() + $2 * interval '1 millisecond',
                failures = CASE WHEN $3 THEN 0 ELSE failures END WHERE host = $1",
    )
    .bind(host)
    .bind(app.config.fetch.host_interval_ms as f64)
    .bind(answered)
    .execute(&app.db)
    .await?;
    Ok(())
}

/// Fetches one object, if one may be fetched now. Whether there was one.
pub async fn work(app: &App) -> anyhow::Result<bool> {
    let Some(claim) = claim(app).await? else {
        return Ok(false);
    };
    if let Some(author) = &claim.awaits {
        let (pending, indexed): (bool, bool) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM fetch_queue WHERE uri = $1),
                    EXISTS (SELECT 1 FROM accounts WHERE uri = $1 AND indexable)",
        )
        .bind(author)
        .fetch_one(&app.db)
        .await?;
        if pending || !indexed {
            // Nothing is asked of the host this time.
            sqlx::query("UPDATE hosts SET not_before = now() WHERE host = $1")
                .bind(&claim.host)
                .execute(&app.db)
                .await?;
        }
        if pending {
            postpone(&app.db, &claim, Duration::from_secs(10), claim.attempts).await?;
            return Ok(true);
        }
        if !indexed {
            settle(&app.db, &claim, None).await?;
            return Ok(true);
        }
    }
    let url = Url::parse(&claim.uri)?;
    let fetched = app.outbound.fetch(&app.db, &url).await?;
    let answered = !matches!(fetched, Fetched::TryAgain(..));
    let object = match &fetched {
        Fetched::Document(document) if document["id"] == claim.uri => Some(object::read(document)),
        _ => None,
    };
    if let Some(Object::Account(account)) = &object {
        learn_handle_domain(app, &claim, &account.username).await?;
    }
    release(app, &claim.host, answered).await?;
    if let Some(object) = object {
        store(app, &claim, object).await?;
        return Ok(true);
    }
    match fetched {
        Fetched::Document(_) => {
            tracing::debug!(uri = claim.uri, "names another id");
            settle(&app.db, &claim, None).await?;
        }
        Fetched::Unavailable(why) => {
            tracing::debug!(uri = claim.uri, why, "not available to index");
            settle(&app.db, &claim, None).await?;
        }
        Fetched::TryAgain(why, after) => {
            tracing::debug!(uri = claim.uri, why, "could not fetch");
            retreat(&app.db, &claim, after).await?;
        }
    }
    Ok(true)
}

/// Asks once a week which domain the handles at a host are at, by way of an
/// account there that is about to be indexed. A server's accounts are taken to
/// have one domain between them. A host that could not say is taken at its
/// last word, and asked again the next day.
async fn learn_handle_domain(app: &App, claim: &Claim, username: &str) -> anyhow::Result<()> {
    let due: bool =
        sqlx::query_scalar("SELECT handle_domain_due_at <= now() FROM hosts WHERE host = $1")
            .bind(&claim.host)
            .fetch_one(&app.db)
            .await?;
    if !due {
        return Ok(());
    }
    let domain = app
        .outbound
        .handle_domain(&claim.host, username, &claim.uri)
        .await;
    sqlx::query(
        "UPDATE hosts SET handle_domain = COALESCE($2, handle_domain),
                handle_domain_due_at = now() + CASE WHEN $2 IS NULL THEN interval '1 day'
                                                    ELSE interval '7 days' END
          WHERE host = $1",
    )
    .bind(&claim.host)
    .bind(domain)
    .execute(&app.db)
    .await?;
    Ok(())
}

async fn store(app: &App, claim: &Claim, object: Object) -> anyhow::Result<()> {
    let author = match &object {
        Object::Post(post) => Some(&post.author),
        Object::Repost(repost) => Some(&repost.author),
        Object::Account(_) | Object::Refused(_) => None,
    };
    if let Some(author) = author {
        let author_known: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM accounts WHERE uri = $1)")
                .bind(author)
                .fetch_one(&app.db)
                .await?;
        if !author_known && claim.awaits.is_none() {
            discover(app, std::slice::from_ref(author), Priority::New).await?;
            sqlx::query("UPDATE fetch_queue SET awaits = $3 WHERE uri = $1 AND generation = $2")
                .bind(&claim.uri)
                .bind(claim.generation)
                .bind(author)
                .execute(&app.db)
                .await?;
            postpone(&app.db, claim, Duration::from_secs(5), claim.attempts).await?;
            return Ok(());
        }
    }
    if let Object::Refused(why) = object {
        tracing::debug!(uri = claim.uri, why, "may not be indexed");
    }
    settle(&app.db, claim, Some(object)).await
}

/// Ends a fetch with what it found: stored if it may be, and otherwise
/// removed if it had been. Nothing is written if the object was announced as
/// changed or deleted meanwhile.
async fn settle(db: &PgPool, claim: &Claim, object: Option<Object>) -> anyhow::Result<()> {
    let mut tx = db.begin().await?;
    let current = sqlx::query("DELETE FROM fetch_queue WHERE uri = $1 AND generation = $2")
        .bind(&claim.uri)
        .bind(claim.generation)
        .execute(&mut *tx)
        .await?
        .rows_affected()
        == 1;
    if !current {
        return Ok(());
    }
    let mut keep_account = false;
    let mut keep_post = false;
    let mut keep_repost = false;
    match object {
        Some(Object::Account(account)) => {
            keep_account = true;
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO accounts (uri, host, domain, username, display_name, indexable)
                 VALUES ($1, $2, COALESCE((SELECT handle_domain FROM hosts WHERE host = $2), $2),
                         $3, $4, $5)
                 ON CONFLICT (uri) DO UPDATE
                    SET domain = EXCLUDED.domain, username = EXCLUDED.username, display_name = EXCLUDED.display_name,
                        indexable = EXCLUDED.indexable, checked_at = now()
                 RETURNING id",
            )
            .bind(&claim.uri)
            .bind(&claim.host)
            .bind(&account.username)
            .bind(&account.display_name)
            .bind(account.indexable)
            .fetch_one(&mut *tx)
            .await?;
            if !account.indexable {
                for forget in [
                    "DELETE FROM posts WHERE account_id = $1",
                    "DELETE FROM reposts WHERE account_id = $1",
                ] {
                    sqlx::query(forget).bind(id).execute(&mut *tx).await?;
                }
            }
        }
        Some(Object::Post(post)) => {
            // Locked, so that the author cannot withdraw in between.
            keep_post = sqlx::query(
                "INSERT INTO posts (uri, account_id, language, published_at, text_key, in_reply_to)
                 SELECT $1, a.id, $3::text, $4::timestamptz, lower(normalize($6::text, NFKC)), $7::text
                   FROM accounts a
                  WHERE a.uri = $2 AND a.indexable AND $4 > now() - make_interval(days => $5)
                    FOR SHARE
                 ON CONFLICT (uri) DO UPDATE
                    SET account_id = EXCLUDED.account_id, language = EXCLUDED.language,
                        published_at = EXCLUDED.published_at, text_key = EXCLUDED.text_key,
                        in_reply_to = EXCLUDED.in_reply_to, checked_at = now()",
            )
            .bind(&claim.uri)
            .bind(&post.author)
            .bind(&post.language)
            .bind(post.published)
            .bind(POST_WINDOW_DAYS)
            .bind(&post.text)
            .bind(&post.in_reply_to)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                == 1;
        }
        Some(Object::Repost(repost)) => {
            keep_repost = sqlx::query(
                "INSERT INTO reposts (uri, account_id, post_uri, published_at)
                 SELECT $1, a.id, $3::text, $4::timestamptz FROM accounts a
                  WHERE a.uri = $2 AND a.indexable AND $4 > now() - make_interval(days => $5)
                    FOR SHARE
                 ON CONFLICT (uri) DO UPDATE
                    SET account_id = EXCLUDED.account_id, post_uri = EXCLUDED.post_uri,
                        published_at = EXCLUDED.published_at, checked_at = now()",
            )
            .bind(&claim.uri)
            .bind(&repost.author)
            .bind(&repost.post)
            .bind(repost.published)
            .bind(POST_WINDOW_DAYS)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                == 1;
        }
        Some(Object::Refused(_)) | None => {}
    }
    if !keep_account {
        sqlx::query("DELETE FROM accounts WHERE uri = $1")
            .bind(&claim.uri)
            .execute(&mut *tx)
            .await?;
    }
    if !keep_post {
        sqlx::query("DELETE FROM posts WHERE uri = $1")
            .bind(&claim.uri)
            .execute(&mut *tx)
            .await?;
    }
    if !keep_repost {
        sqlx::query("DELETE FROM reposts WHERE uri = $1")
            .bind(&claim.uri)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn postpone(db: &PgPool, claim: &Claim, wait: Duration, attempts: i32) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE fetch_queue SET due_at = now() + $3 * interval '1 second', attempts = $4
          WHERE uri = $1 AND generation = $2",
    )
    .bind(&claim.uri)
    .bind(claim.generation)
    .bind(wait.as_secs_f64())
    .bind(attempts)
    .execute(db)
    .await?;
    Ok(())
}

/// Waits longer with each failure, of the host and of the object. An object
/// given up on is forgotten, since nobody can say it may still be indexed.
async fn retreat(db: &PgPool, claim: &Claim, after: Option<Duration>) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE hosts SET failures = failures + 1,
                not_before = now() + GREATEST($2, LEAST(21600, 15 * power(2, LEAST(failures, 20))))
                                     * interval '1 second'
          WHERE host = $1",
    )
    .bind(&claim.host)
    .bind(after.map_or(0.0, |a| a.as_secs_f64()))
    .execute(db)
    .await?;
    let attempts = claim.attempts + 1;
    if attempts >= MAX_ATTEMPTS {
        return settle(db, claim, None).await;
    }
    // 1 minute, 4, 16, … up to a day.
    let wait = 60 * 4u64.pow(attempts.clamp(1, 7) as u32 - 1);
    let wait = Duration::from_secs(wait.min(24 * 60 * 60)).max(after.unwrap_or_default());
    postpone(db, claim, wait, attempts).await
}

/// Queues what was last checked six days ago for another look, so that
/// nothing goes a week without one, and drops the posts and reposts that are
/// past their time.
pub async fn maintain(db: &PgPool) -> anyhow::Result<()> {
    for expire in [
        "DELETE FROM posts WHERE published_at < now() - make_interval(days => $1)",
        "DELETE FROM reposts WHERE published_at < now() - make_interval(days => $1)",
    ] {
        sqlx::query(expire)
            .bind(POST_WINDOW_DAYS)
            .execute(db)
            .await?;
    }
    sqlx::query(
        "WITH stale AS (
            (SELECT uri, host, checked_at FROM accounts
              WHERE checked_at < now() - interval '6 days'
                AND NOT EXISTS (SELECT 1 FROM fetch_queue q WHERE q.uri = accounts.uri)
              ORDER BY checked_at LIMIT 5000)
            UNION ALL
            (SELECT p.uri, a.host, p.checked_at FROM posts p JOIN accounts a ON a.id = p.account_id
              WHERE p.checked_at < now() - interval '6 days'
                AND NOT EXISTS (SELECT 1 FROM fetch_queue q WHERE q.uri = p.uri)
              ORDER BY p.checked_at LIMIT 5000)
            UNION ALL
            (SELECT r.uri, a.host, r.checked_at FROM reposts r JOIN accounts a ON a.id = r.account_id
              WHERE r.checked_at < now() - interval '6 days'
                AND NOT EXISTS (SELECT 1 FROM fetch_queue q WHERE q.uri = r.uri)
              ORDER BY r.checked_at LIMIT 5000)
         ), known AS (
            INSERT INTO hosts (host) SELECT DISTINCT host FROM stale ORDER BY host
            ON CONFLICT DO NOTHING
         )
         INSERT INTO fetch_queue (uri, host, priority)
         SELECT uri, host, 2 FROM stale ORDER BY uri ON CONFLICT DO NOTHING",
    )
    .execute(db)
    .await?;
    Ok(())
}
