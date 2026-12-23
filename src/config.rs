//! The provider's configuration, one TOML file.

use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::{Context as _, ensure};
use serde::Deserialize;
use url::Url;

/// Holds database passwords, so it has no `Debug`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where the provider is reached, without a trailing slash. Servers sign
    /// for URLs under it, and the provider's actor lives there.
    pub base_url: String,
    pub bind_address: String,
    pub database_url: String,
    /// Shown to the administrators of the servers using the provider.
    pub name: String,
    pub contact_email: Option<String>,
    pub privacy_policy: Vec<PrivacyPolicy>,
    /// An HTML file served at the base URL, where a server's administrator
    /// ends up who follows the `User-Agent` in their logs. It is read when the
    /// provider starts, and can load nothing but `/statistics`: its styles,
    /// scripts and pictures are in the file.
    pub landing_page: Option<PathBuf>,
    /// Whether anyone may read how much is indexed, as totals over time at
    /// `/statistics`. They are recorded only while it is set. The privacy
    /// policy has to allow it.
    #[serde(default)]
    pub public_statistics: bool,
    /// Where a day begins in `/statistics`, as PostgreSQL names time zones.
    #[serde(default = "utc")]
    pub statistics_time_zone: String,
    pub admission: Admission,
    #[serde(default)]
    pub fetch: Fetch,
    /// For tests alone: hosts reached at a plain `http` address in place of
    /// `https` at their own, as `host = "127.0.0.1:3000"`.
    #[serde(default)]
    pub test_routes: HashMap<String, String>,
}

fn utc() -> String {
    "UTC".to_owned()
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyPolicy {
    pub url: String,
    /// ISO 639-1.
    pub language: String,
}

/// Which servers may register: see [`crate::admission`].
#[derive(Clone, Deserialize)]
#[serde(tag = "policy", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Admission {
    /// The domains listed here.
    Allowlist { domains: Vec<String> },
    /// The instances eunha space hosts, as its control plane's database has
    /// them.
    EunhaSpace { database_url: String },
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Fetch {
    pub workers: usize,
    /// How long to leave a host alone after each request to it.
    pub host_interval_ms: u64,
    /// Networks that may be reached although they are private.
    pub allowed_private_networks: Vec<String>,
}

impl Default for Fetch {
    fn default() -> Self {
        Self {
            workers: 8,
            host_interval_ms: 1000,
            allowed_private_networks: vec![],
        }
    }
}

impl Config {
    pub fn from_file(path: &std::path::Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        // The error's own rendering quotes the line, which may be a password.
        let config: Self = toml::from_str(&text)
            .map_err(|e| anyhow::anyhow!("{}: {}", path.display(), e.message()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let url = Url::parse(&self.base_url).context("base_url is not a URL")?;
        ensure!(
            url.scheme() == "https" || !self.test_routes.is_empty(),
            "base_url must be https"
        );
        ensure!(
            url.host().is_some() && url.query().is_none() && url.fragment().is_none(),
            "base_url must be a host and perhaps a path"
        );
        ensure!(
            !self.base_url.ends_with('/'),
            "base_url must not end with a slash"
        );
        ensure!(!self.name.trim().is_empty(), "name is empty");
        // The spec requires one wherever sensitive data is received, and
        // search terms are.
        ensure!(!self.privacy_policy.is_empty(), "privacy_policy is empty");
        ensure!(self.fetch.workers > 0, "fetch.workers is zero");
        Ok(())
    }

    /// `base_url`'s scheme, host and port.
    pub fn origin(&self) -> String {
        Url::parse(&self.base_url).map_or_else(
            |_| self.base_url.clone(),
            |url| url.origin().ascii_serialization(),
        )
    }

    /// `base_url`'s path: empty when it has none.
    pub fn base_path(&self) -> &str {
        self.base_url.strip_prefix(&self.origin()).unwrap_or("")
    }

    /// `base_url`'s host, with its port if it names one.
    pub fn authority(&self) -> String {
        let origin = self.origin();
        origin
            .split_once("://")
            .map_or(origin.clone(), |(_, host)| host.to_owned())
    }
}
