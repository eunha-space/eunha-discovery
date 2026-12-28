//! A discovery provider for the fediverse: a Fediverse Auxiliary Service
//! Provider (FASP) that servers register with to search for accounts they
//! have never seen.
//!
//! It indexes only accounts that say they are `discoverable`, learning of
//! them from the servers that use it and reading each at its origin. Which
//! servers may use it is up to an [`admission`] policy.

pub mod admission;
pub mod api;
pub mod config;
pub mod limit;
pub mod object;
pub mod outbound;
pub mod queue;
pub mod responses;
pub mod search;
pub mod servers;
pub mod signing;
pub mod statistics;

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use axum::body::Bytes;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

pub use config::Config;

pub struct App {
    pub config: Config,
    pub db: PgPool,
    pub outbound: outbound::Outbound,
    pub admission: Box<dyn admission::Admission>,
    pub actor_public_key_pem: String,
    /// `landing_page`'s HTML.
    pub landing_page: Option<Bytes>,
    /// The totals last counted, and when.
    pub statistics: tokio::sync::Mutex<Option<(Instant, serde_json::Value)>>,
    /// Searches, by server.
    pub searches: limit::Limiter,
    /// Questions of what answers a post, by server.
    pub lookups: limit::Limiter,
    /// Registrations, by domain: each has the provider fetch an actor before
    /// it knows who is asking.
    pub registrations: limit::Limiter,
}

impl App {
    /// Connects to the database, brings it up to date, and reads the actor's
    /// key, made if there is none.
    pub async fn new(config: Config) -> anyhow::Result<Arc<Self>> {
        config.validate()?;
        let landing_page = match &config.landing_page {
            Some(path) => {
                let html =
                    std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
                Some(html.into())
            }
            None => None,
        };
        let db = PgPoolOptions::new()
            .max_connections(config.fetch.workers as u32 + 8)
            .acquire_timeout(Duration::from_secs(10))
            .connect(&config.database_url)
            .await
            .context("connect to the provider's database")?;
        sqlx::migrate!().run(&db).await?;
        let words: bool = sqlx::query_scalar("SELECT cardinality(show_trgm('은하')) > 0")
            .fetch_one(&db)
            .await?;
        if !words {
            tracing::warn!(
                "the database's locale knows only ASCII letters, so names in other scripts \
                 are found by what they contain but not by what is close to them"
            );
        }
        sqlx::query("SELECT now() AT TIME ZONE $1")
            .bind(&config.statistics_time_zone)
            .execute(&db)
            .await
            .context("statistics_time_zone is not a time zone PostgreSQL knows")?;
        let (private, public) = actor_key(&db).await?;
        let outbound = outbound::Outbound::new(&config, &private)?;
        let admission = admission::from_config(&config.admission)?;
        Ok(Arc::new(Self {
            config,
            db,
            outbound,
            admission,
            actor_public_key_pem: public,
            landing_page,
            statistics: Default::default(),
            searches: limit::Limiter::new(60, 10.0),
            lookups: limit::Limiter::new(60, 10.0),
            registrations: limit::Limiter::new(10, 0.1),
        }))
    }

    /// Runs the workers, until the task is dropped.
    pub fn spawn_workers(self: &Arc<Self>) -> tokio::task::JoinSet<()> {
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..self.config.fetch.workers {
            let app = self.clone();
            tasks.spawn(async move {
                loop {
                    let worked = queue::work(&app).await;
                    rest(worked, "a fetch failed").await;
                }
            });
        }
        let app = self.clone();
        tasks.spawn(async move {
            loop {
                let worked = servers::share(&app).await;
                rest(worked, "data sharing failed").await;
            }
        });
        let app = self.clone();
        tasks.spawn(async move {
            let mut minute = tokio::time::interval(Duration::from_secs(60));
            loop {
                minute.tick().await;
                if let Err(error) = servers::review(&app).await {
                    tracing::error!(%error, "could not review the servers' admission");
                }
                if app.config.public_statistics
                    && let Err(error) = statistics::record(&app.db).await
                {
                    tracing::error!(%error, "could not record the totals");
                }
                if let Err(error) = queue::maintain(&app.db).await {
                    tracing::error!(%error, "maintenance failed");
                }
            }
        });
        tasks
    }

    /// Serves until `stop`.
    pub async fn serve(
        self: Arc<Self>,
        listener: tokio::net::TcpListener,
        stop: impl Future<Output = ()> + Send + 'static,
    ) -> anyhow::Result<()> {
        let tasks = self.spawn_workers();
        axum::serve(listener, api::router(self))
            .with_graceful_shutdown(stop)
            .await?;
        drop(tasks);
        Ok(())
    }
}

/// Waits when there was nothing to do, and longer when it went wrong.
async fn rest(worked: anyhow::Result<bool>, what: &'static str) {
    match worked {
        Ok(true) => {}
        Ok(false) => tokio::time::sleep(Duration::from_millis(500)).await,
        Err(error) => {
            tracing::error!(%error, "{what}");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}

async fn actor_key(db: &PgPool) -> anyhow::Result<(String, String)> {
    let read = "SELECT private_key_pem, public_key_pem FROM actor_key";
    if let Some(key) = sqlx::query_as(read).fetch_optional(db).await? {
        return Ok(key);
    }
    let (private, public) = tokio::task::spawn_blocking(|| {
        ojak::sig::signature::generate_rsa_keypair(&mut rand::rand_core::UnwrapErr(
            rand::rngs::SysRng,
        ))
    })
    .await?
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    sqlx::query(
        "INSERT INTO actor_key (private_key_pem, public_key_pem) VALUES ($1, $2)
         ON CONFLICT DO NOTHING",
    )
    .bind(private)
    .bind(public)
    .execute(db)
    .await?;
    Ok(sqlx::query_as(read).fetch_one(db).await?)
}
