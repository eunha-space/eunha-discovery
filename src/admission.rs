//! Which servers the provider takes registrations from.
//!
//! A policy is all the provider knows about who runs it: everything else is
//! the FASP protocol. [`EunhaSpace`] admits the instances Eunha Space hosts,
//! and is the only code here that knows of Eunha Space's control plane.

use std::future::Future;
use std::pin::Pin;

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

pub type Answer<'a, T> = Pin<Box<dyn Future<Output = anyhow::Result<T>> + Send + 'a>>;

/// Decides which servers may use the provider. An error means the policy
/// could not tell: a registration is answered as to be tried again, and a
/// server already registered is left as it is.
pub trait Admission: Send + Sync {
    /// The policy's own lasting name for the server at `domain`, if it may
    /// use the provider.
    fn admit<'a>(&'a self, domain: &'a str) -> Answer<'a, Option<String>>;

    /// The domain the server [`admit`](Self::admit) named `reference` has
    /// now, if it still may.
    fn current<'a>(&'a self, reference: &'a str) -> Answer<'a, Option<String>>;
}

pub fn from_config(config: &crate::config::Admission) -> anyhow::Result<Box<dyn Admission>> {
    Ok(match config {
        crate::config::Admission::Allowlist { domains } => Box::new(Allowlist(domains.clone())),
        crate::config::Admission::EunhaSpace { database_url } => {
            Box::new(EunhaSpace::connect(database_url)?)
        }
    })
}

/// The domains the configuration lists.
pub struct Allowlist(pub Vec<String>);

impl Admission for Allowlist {
    fn admit<'a>(&'a self, domain: &'a str) -> Answer<'a, Option<String>> {
        let listed = self.0.iter().any(|d| d.eq_ignore_ascii_case(domain));
        Box::pin(async move { Ok(listed.then(|| domain.to_owned())) })
    }

    fn current<'a>(&'a self, reference: &'a str) -> Answer<'a, Option<String>> {
        self.admit(reference)
    }
}

/// The instances Eunha Space hosts that are running and federate freely.
pub struct EunhaSpace(PgPool);

impl EunhaSpace {
    /// Connects when first asked, so that the provider starts and serves the
    /// servers it has while the control plane's database is away.
    pub fn connect(database_url: &str) -> anyhow::Result<Self> {
        Ok(Self(
            PgPoolOptions::new()
                .max_connections(2)
                .acquire_timeout(std::time::Duration::from_secs(5))
                .connect_lazy(database_url)
                // Its message may quote the URL.
                .map_err(|_| anyhow::anyhow!("admission.database_url is not a database URL"))?,
        ))
    }
}

impl Admission for EunhaSpace {
    fn admit<'a>(&'a self, domain: &'a str) -> Answer<'a, Option<String>> {
        Box::pin(async move {
            Ok(sqlx::query_scalar(
                "SELECT t.id::text FROM tenants t
                   JOIN tenant_configuration c ON c.tenant_id = t.id
                  WHERE lower(t.domain) = lower($1) AND t.lifecycle_state = 'ready'
                    AND t.desired_state = 'running' AND NOT c.limited_federation_mode",
            )
            .bind(domain)
            .fetch_optional(&self.0)
            .await?)
        })
    }

    fn current<'a>(&'a self, reference: &'a str) -> Answer<'a, Option<String>> {
        Box::pin(async move {
            Ok(sqlx::query_scalar(
                "SELECT lower(t.domain) FROM tenants t
                   JOIN tenant_configuration c ON c.tenant_id = t.id
                  WHERE t.id::text = $1 AND t.lifecycle_state = 'ready'
                    AND t.desired_state = 'running' AND NOT c.limited_federation_mode",
            )
            .bind(reference)
            .fetch_optional(&self.0)
            .await?)
        })
    }
}
