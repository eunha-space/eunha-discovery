//! The servers registered here: whether they are still admitted, and what
//! data sharing asks of them.

use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::App;

/// How many URIs to take in one announcement.
pub const BATCH: i32 = 100;
/// How many posts to ask a server for when it joins. Accounts are asked for
/// until there are no more.
const BACKFILL_POSTS: i32 = 75_000;
/// With more than this waiting to be fetched, no more is asked for.
const BUSY: i64 = 20_000;

/// Has private keys, so it has no `Debug`.
#[derive(Clone)]
pub struct Server {
    pub id: Uuid,
    pub domain: String,
    pub base_url: String,
    pub fasp_id: String,
    pub public_key: [u8; 32],
    pub private_key_pem: String,
    pub admitted: bool,
}

type Row = (Uuid, String, String, String, Vec<u8>, String, bool);

impl Server {
    pub async fn find(db: &PgPool, id: Uuid) -> anyhow::Result<Option<Self>> {
        let row: Option<Row> = sqlx::query_as(
            "SELECT id, domain, base_url, fasp_id, public_key, private_key_pem, admitted
               FROM servers WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(db)
        .await?;
        row.map(
            |(id, domain, base_url, fasp_id, public_key, private_key_pem, admitted)| {
                Ok(Self {
                    id,
                    domain,
                    base_url,
                    fasp_id,
                    public_key: public_key
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("server {id} has no Ed25519 key"))?,
                    private_key_pem,
                    admitted,
                })
            },
        )
        .transpose()
    }

    pub async fn enabled(&self, db: &PgPool, capability: &str) -> sqlx::Result<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM server_capabilities
                             WHERE server_id = $1 AND capability = $2)",
        )
        .bind(self.id)
        .bind(capability)
        .fetch_one(db)
        .await
    }
}

/// Asks one server that is due for what data sharing still lacks: a
/// subscription to each category's events, a backfill of each, and the next
/// batch of a backfill that has more. Whether one was due.
///
/// Only a server that has `data_sharing` on is ever asked for anything.
pub async fn share(app: &App) -> anyhow::Result<bool> {
    // Leased, so that a restart midway is not the end of it.
    let id: Option<Uuid> = sqlx::query_scalar(
        "UPDATE servers SET sharing_due_at = now() + interval '5 minutes'
          WHERE id = (SELECT s.id FROM servers s
                        JOIN server_capabilities c ON c.server_id = s.id
                             AND c.capability = 'data_sharing'
                       WHERE s.admitted AND s.sharing_due_at <= now()
                       ORDER BY s.sharing_due_at LIMIT 1 FOR UPDATE OF s SKIP LOCKED)
          RETURNING id",
    )
    .fetch_optional(&app.db)
    .await?;
    let Some(id) = id else { return Ok(false) };
    let Some(server) = Server::find(&app.db, id).await? else {
        return Ok(true);
    };
    match share_with(app, &server).await {
        Ok(waiting) => {
            // Announced meanwhile that there is more: that set it due again.
            sqlx::query(
                "UPDATE servers SET sharing_failures = 0,
                        sharing_due_at = CASE
                            WHEN $2 THEN now() + interval '1 minute'
                            WHEN EXISTS (SELECT 1 FROM backfills
                                          WHERE server_id = $1 AND more) THEN now()
                        END
                  WHERE id = $1",
            )
            .bind(id)
            .bind(waiting)
            .execute(&app.db)
            .await?;
        }
        Err(error) => {
            tracing::warn!(domain = server.domain, %error, "could not set up data sharing");
            sqlx::query(
                "UPDATE servers SET sharing_failures = sharing_failures + 1,
                        sharing_due_at = now() + interval '1 second'
                            * LEAST(21600, 5 * power(2, LEAST(sharing_failures, 20)))
                  WHERE id = $1",
            )
            .bind(id)
            .execute(&app.db)
            .await?;
        }
    }
    Ok(true)
}

/// Whether something is left for when the queue is shorter.
async fn share_with(app: &App, server: &Server) -> anyhow::Result<bool> {
    for category in ["account", "content"] {
        let subscribed: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM subscriptions WHERE server_id = $1 AND category = $2)",
        )
        .bind(server.id)
        .bind(category)
        .fetch_one(&app.db)
        .await?;
        if !subscribed {
            let id = create(
                app,
                server,
                "/data_sharing/v0/event_subscriptions",
                &json!({
                    "category": category,
                    "subscriptionType": "lifecycle",
                    "maxBatchSize": BATCH,
                }),
                "subscription",
            )
            .await?;
            sqlx::query(
                "INSERT INTO subscriptions (server_id, category, remote_id)
                 VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            )
            .bind(server.id)
            .bind(category)
            .bind(id)
            .execute(&app.db)
            .await?;
        }
    }
    for category in ["account", "content"] {
        let backfill: Option<(String, i32, bool)> = sqlx::query_as(
            "SELECT remote_id, received, more FROM backfills
              WHERE server_id = $1 AND category = $2",
        )
        .bind(server.id)
        .bind(category)
        .fetch_optional(&app.db)
        .await?;
        if matches!(backfill, Some((_, _, false))) {
            continue;
        }
        let waiting: i64 = sqlx::query_scalar("SELECT count(*) FROM fetch_queue")
            .fetch_one(&app.db)
            .await?;
        if waiting > BUSY {
            return Ok(true);
        }
        let Some((id, received, _)) = backfill else {
            let id = create(
                app,
                server,
                "/data_sharing/v0/backfill_requests",
                &json!({ "category": category, "maxCount": BATCH }),
                "backfillRequest",
            )
            .await?;
            // The first batch may have come before this answer did.
            sqlx::query(
                "INSERT INTO backfills (server_id, category, remote_id)
                 VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            )
            .bind(server.id)
            .bind(category)
            .bind(id)
            .execute(&app.db)
            .await?;
            continue;
        };
        sqlx::query("UPDATE backfills SET more = false WHERE server_id = $1 AND category = $2")
            .bind(server.id)
            .bind(category)
            .execute(&app.db)
            .await?;
        if category == "content" && received >= BACKFILL_POSTS {
            continue;
        }
        let path = format!("/data_sharing/v0/backfill_requests/{id}/continuation");
        let answered = app.outbound.call_server(server, &path, None).await;
        // 404: there is no more after all.
        if !matches!(answered, Ok((200..300 | 404, _))) {
            sqlx::query("UPDATE backfills SET more = true WHERE server_id = $1 AND category = $2")
                .bind(server.id)
                .bind(category)
                .execute(&app.db)
                .await?;
            let (status, _) = answered?;
            anyhow::bail!("a continuation was answered {status}");
        }
    }
    Ok(false)
}

/// POSTs something for the server to create, and returns the id it has there.
async fn create(
    app: &App,
    server: &Server,
    path: &str,
    body: &Value,
    kind: &str,
) -> anyhow::Result<String> {
    let (status, answer) = app.outbound.call_server(server, path, Some(body)).await?;
    anyhow::ensure!(status == 201, "{path} answered {status}");
    remote_id(&answer[kind]["id"]).ok_or_else(|| anyhow::anyhow!("{path} answered without an id"))
}

/// An identifier a server made, which may be a number, and which goes into
/// a path.
pub fn remote_id(value: &Value) -> Option<String> {
    let id = match value {
        Value::String(id) => id.clone(),
        Value::Number(id) => id.to_string(),
        _ => return None,
    };
    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    ((1..=128).contains(&id.len()) && id.bytes().all(plain)).then_some(id)
}

/// Asks the admission policy about every server again. One it no longer
/// admits is not listened to, and its accounts leave the index at once; one
/// admitted again is asked for them anew. A server whose domain changed is
/// followed to it.
pub async fn review(app: &App) -> anyhow::Result<()> {
    let servers: Vec<(Uuid, String, String, bool)> =
        sqlx::query_as("SELECT id, domain, admission_ref, admitted FROM servers")
            .fetch_all(&app.db)
            .await?;
    for (id, domain, reference, admitted) in servers {
        let current = app.admission.current(&reference).await?;
        if admitted && current.as_deref() == Some(domain.as_str()) {
            continue;
        }
        if !admitted && current.is_none() {
            continue;
        }
        let mut tx = app.db.begin().await?;
        // What is still under its old domain, or no longer to be shown.
        sqlx::query("DELETE FROM fetch_queue WHERE host = $1")
            .bind(&domain)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM accounts WHERE host = $1")
            .bind(&domain)
            .execute(&mut *tx)
            .await?;
        match &current {
            None => {
                sqlx::query(
                    "UPDATE servers SET admitted = false, updated_at = now() WHERE id = $1",
                )
                .bind(id)
                .execute(&mut *tx)
                .await?;
                tracing::info!(domain, "a server is no longer admitted");
            }
            Some(now) => {
                sqlx::query("DELETE FROM backfills WHERE server_id = $1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    "UPDATE servers SET admitted = true, domain = $2, sharing_due_at = now(),
                            sharing_failures = 0, updated_at = now(),
                            base_url = 'https://' || $2
                                       || substr(base_url, length('https://' || domain) + 1)
                      WHERE id = $1",
                )
                .bind(id)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                tracing::info!(domain = now, "a server is admitted again, or has moved");
            }
        }
        tx.commit().await?;
    }
    Ok(())
}
