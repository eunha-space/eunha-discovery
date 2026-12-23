//! Requests the provider makes: signed posts to the servers registered here,
//! and fetches of what they announce, signed as the provider's own actor.
//!
//! ojak's client guards every request against private addresses, and ojak
//! signs. Its `Fetcher` is not used, because the scheme each host accepts has
//! to be kept across restarts and forgotten after a while, and because only
//! a redirect within the same origin may be followed here.

use std::collections::HashMap;
use std::time::Duration;

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use ojak::client::{Client, ClientConfig, RequestError, Response};
use ojak::sig::rfc9421::{self, SigningKey};
use ojak::sig::signature::PrivateKey;
use serde_json::Value;
use sqlx::PgPool;
use url::Url;

use crate::config::Config;
use crate::signing;

const MAX_REDIRECTS: usize = 3;
/// How long one fetch may take, its redirects and second attempts included.
const DEADLINE: Duration = Duration::from_secs(30);
/// How long finding out a host's handle domain may take.
const WEBFINGER_DEADLINE: Duration = Duration::from_secs(15);

pub struct Outbound {
    client: Client,
    routes: HashMap<String, String>,
    key_id: String,
    key: PrivateKey,
}

/// What came of a fetch.
#[derive(Debug)]
pub enum Fetched {
    Document(Value),
    /// The origin says there is nothing for the public here, or what it
    /// serves cannot be trusted.
    Unavailable(String),
    /// The host could not answer. How long it asked to be left alone, if it
    /// said.
    TryAgain(String, Option<Duration>),
}

#[derive(Clone, Copy, PartialEq)]
enum Scheme {
    Rfc9421,
    Cavage,
}

impl Scheme {
    fn name(self) -> &'static str {
        match self {
            Self::Rfc9421 => "rfc9421",
            Self::Cavage => "cavage",
        }
    }

    fn other(self) -> Self {
        match self {
            Self::Rfc9421 => Self::Cavage,
            Self::Cavage => Self::Rfc9421,
        }
    }
}

impl Outbound {
    pub fn new(config: &Config, private_key_pem: &str) -> anyhow::Result<Self> {
        let allow_private = config
            .fetch
            .allowed_private_networks
            .iter()
            .map(|n| n.parse::<ipnet::IpNet>())
            .collect::<Result<_, _>>()?;
        let client = Client::new(ClientConfig {
            allow_private,
            user_agent: format!(
                "eunha-discovery/{} (+{})",
                env!("CARGO_PKG_VERSION"),
                config.base_url
            ),
            timeout: Duration::from_secs(15),
            ..ClientConfig::default()
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(Self {
            client,
            routes: config.test_routes.clone(),
            key_id: format!("{}/actor#main-key", config.base_url),
            key: PrivateKey::from_pem(private_key_pem).map_err(|e| anyhow::anyhow!("{e}"))?,
        })
    }

    /// Whether the provider would ask `url` for anything at all.
    pub fn accepts(&self, url: &Url) -> bool {
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
    }

    /// Where to send a request for `url`: there, unless a test routes its
    /// host elsewhere, in which case it still names the host it is for.
    fn route(&self, url: &Url, headers: &mut HeaderMap) -> anyhow::Result<Url> {
        let Some(address) = self.routes.get(&host_of(url)) else {
            return Ok(url.clone());
        };
        headers.insert("host", host_of(url).parse()?);
        let path = &url[url::Position::BeforePath..];
        Ok(Url::parse(&format!("http://{address}{path}"))?)
    }

    /// POSTs `body` to a server's FASP API, signed with the key made for it.
    /// An answer that is a success has to be signed by the server.
    pub async fn call_server(
        &self,
        server: &crate::servers::Server,
        path: &str,
        body: Option<&Value>,
    ) -> anyhow::Result<(u16, Value)> {
        let url = format!("{}{path}", server.base_url);
        let body = body.map(ToString::to_string).unwrap_or_default();
        let (seed, _) = signing::parse_ed25519(&server.private_key_pem)?;
        let signed = rfc9421::sign_request(
            "POST",
            &url,
            Some(body.as_bytes()),
            &server.fasp_id,
            &SigningKey::Ed25519(&seed),
            signing::now(),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let digest = signed
            .content_digest
            .unwrap_or_else(|| rfc9421::content_digest(body.as_bytes()));
        let mut headers = headers(&[
            ("accept", "application/json"),
            ("content-type", "application/json"),
            ("content-digest", &digest),
            ("signature-input", &signed.signature_input),
            ("signature", &signed.signature),
        ])?;
        let target = self.route(&Url::parse(&url)?, &mut headers)?;
        let response = self
            .client
            .post(&target, headers, body.into_bytes())
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if !(200..300).contains(&response.status) {
            return Ok((response.status, Value::Null));
        }
        signing::verify_response(
            response.status,
            &response.headers,
            &response.body,
            &server.public_key,
        )
        .map_err(|e| anyhow::anyhow!("the server's answer: {e}"))?;
        let value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        Ok((response.status, value))
    }

    /// Fetches an ActivityPub object from its origin, following redirects
    /// that stay there. The document returned names an `id` on that origin.
    pub async fn fetch(&self, db: &PgPool, url: &Url) -> anyhow::Result<Fetched> {
        match tokio::time::timeout(DEADLINE, self.follow(db, url)).await {
            Ok(fetched) => fetched,
            Err(_) => Ok(Fetched::TryAgain("timed out".into(), None)),
        }
    }

    async fn follow(&self, db: &PgPool, url: &Url) -> anyhow::Result<Fetched> {
        let mut url = url.clone();
        for _ in 0..=MAX_REDIRECTS {
            if !self.accepts(&url) {
                return Ok(Fetched::Unavailable("not an https URL".into()));
            }
            let response = match self.knock(db, &url).await? {
                Ok(response) => response,
                Err(RequestError::Network(error)) => {
                    return Ok(Fetched::TryAgain(format!("network: {error}"), None));
                }
                Err(error) => return Ok(Fetched::Unavailable(error.to_string())),
            };
            match response.status {
                200..=299 => return Ok(establish(&url, &response)),
                301 | 302 | 303 | 307 | 308 => {
                    let next = header(&response, "location").and_then(|l| url.join(l).ok());
                    match next {
                        Some(next) if next.origin() == url.origin() => url = next,
                        _ => return Ok(Fetched::Unavailable("redirected elsewhere".into())),
                    }
                }
                408 | 429 | 500.. => {
                    let after = header(&response, "retry-after")
                        .and_then(|v| v.trim().parse().ok())
                        .map(|s: u64| Duration::from_secs(s.min(24 * 60 * 60)));
                    return Ok(Fetched::TryAgain(
                        format!("answered {}", response.status),
                        after,
                    ));
                }
                status => return Ok(Fetched::Unavailable(format!("answered {status}"))),
            }
        }
        Ok(Fetched::Unavailable("too many redirects".into()))
    }

    /// "Double-knocking": RFC 9421 first, and draft-cavage when that is
    /// refused; or the other way around for a host known to take only
    /// draft-cavage, until a week has passed.
    async fn knock(
        &self,
        db: &PgPool,
        url: &Url,
    ) -> anyhow::Result<Result<Response, RequestError>> {
        let host = host_of(url);
        let cavage: Option<bool> = sqlx::query_scalar(
            "SELECT scheme = 'cavage' FROM hosts
              WHERE host = $1 AND scheme_seen_at > now() - interval '7 days'",
        )
        .bind(&host)
        .fetch_optional(db)
        .await?;
        let first = if cavage == Some(true) {
            Scheme::Cavage
        } else {
            Scheme::Rfc9421
        };
        let mut scheme = first;
        let mut answer = self.get(url, scheme).await?;
        if matches!(&answer, Ok(r) if r.status == 401 || r.status == 403) {
            scheme = first.other();
            answer = self.get(url, scheme).await?;
        }
        // Known already, and still so: left alone, for its week to run out.
        let unchanged = cavage == Some(true) && scheme == Scheme::Cavage;
        if !unchanged && matches!(&answer, Ok(r) if (200..300).contains(&r.status)) {
            sqlx::query("UPDATE hosts SET scheme = $2, scheme_seen_at = now() WHERE host = $1")
                .bind(&host)
                .bind(scheme.name())
                .execute(db)
                .await?;
        }
        Ok(answer)
    }

    /// The domain the handle of the account `actor` at `host` is at: `host`, or
    /// the one `host` names, once that one says the same (Mastodon's
    /// `LOCAL_DOMAIN` beside its `WEB_DOMAIN`). `None` when they do not say.
    pub async fn handle_domain(&self, host: &str, username: &str, actor: &str) -> Option<String> {
        let find = async {
            let said = self.webfinger(host, username, host, actor).await?;
            if said == host {
                return Some(said);
            }
            let confirmed = self.webfinger(&said, username, &said, actor).await?;
            (confirmed == said).then_some(said)
        };
        tokio::time::timeout(WEBFINGER_DEADLINE, find).await.ok()?
    }

    /// The domain of the subject that `host` gives `username@domain`, if the
    /// answer is about `actor`. Redirects may lead to another host, as they do
    /// from a handle domain to where its server is.
    async fn webfinger(
        &self,
        host: &str,
        username: &str,
        domain: &str,
        actor: &str,
    ) -> Option<String> {
        let mut url = Url::parse(&format!("https://{host}/.well-known/webfinger")).ok()?;
        url.query_pairs_mut()
            .append_pair("resource", &format!("acct:{username}@{domain}"));
        for _ in 0..=MAX_REDIRECTS {
            if !self.accepts(&url) {
                return None;
            }
            let accept = "application/jrd+json, application/json";
            let mut headers = headers(&[("accept", accept)]).ok()?;
            let target = self.route(&url, &mut headers).ok()?;
            let response = self.client.get_direct(&target, headers).await.ok()?;
            match response.status {
                200 => return subject_domain(&response.body, username, actor),
                301 | 302 | 303 | 307 | 308 => {
                    url = url.join(header(&response, "location")?).ok()?;
                }
                _ => return None,
            }
        }
        None
    }

    async fn get(
        &self,
        url: &Url,
        scheme: Scheme,
    ) -> anyhow::Result<Result<Response, RequestError>> {
        let mut headers = headers(&[("accept", ojak::fetch::ACTIVITY_ACCEPT)])?;
        match scheme {
            Scheme::Rfc9421 => {
                let signed = rfc9421::sign_request(
                    "GET",
                    url.as_str(),
                    None,
                    &self.key_id,
                    &SigningKey::Rsa(&self.key),
                    signing::now(),
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                headers.insert("signature-input", signed.signature_input.parse()?);
                headers.insert("signature", signed.signature.parse()?);
            }
            Scheme::Cavage => {
                let signed = ojak::sig::signature::sign_get_with_key(
                    url.as_str(),
                    &self.key_id,
                    &self.key,
                    signing::now(),
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                headers.insert("date", signed.date.parse()?);
                headers.insert("signature", signed.signature.parse()?);
            }
        }
        let target = self.route(url, &mut headers)?;
        Ok(self.client.get_direct(&target, headers).await)
    }
}

/// The document a response carries, when it is one that its origin vouches
/// for.
fn establish(url: &Url, response: &Response) -> Fetched {
    let refuse = |why: &str| Fetched::Unavailable(why.to_owned());
    if !header(response, "content-type").is_some_and(ojak::fetch::is_activity_content_type) {
        return refuse("not ActivityPub");
    }
    let Ok(document) = serde_json::from_slice::<Value>(&response.body) else {
        return refuse("not JSON");
    };
    match document["id"].as_str().map(Url::parse) {
        Some(Ok(id)) if id.origin() == url.origin() => Fetched::Document(document),
        _ => refuse("not vouched for by its origin"),
    }
}

/// The domain in a WebFinger answer's subject, when that is `username` there
/// and the answer links to `actor`.
fn subject_domain(body: &[u8], username: &str, actor: &str) -> Option<String> {
    let answer: Value = serde_json::from_slice(body).ok()?;
    let links = answer["links"].as_array()?;
    if !links
        .iter()
        .any(|l| l["rel"] == "self" && l["href"] == actor)
    {
        return None;
    }
    let (name, domain) = answer["subject"]
        .as_str()?
        .strip_prefix("acct:")?
        .rsplit_once('@')?;
    if !name.eq_ignore_ascii_case(username) || domain.contains(['/', '?', '#', '\\']) {
        return None;
    }
    let url = Url::parse(&format!("https://{domain}/")).ok()?;
    Some(host_of(&url))
}

/// A URL's host, with its port when it names one: what requests are paced by.
pub fn host_of(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    url.port()
        .map_or_else(|| host.to_owned(), |port| format!("{host}:{port}"))
}

fn header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
    response.headers.get(name)?.to_str().ok()
}

fn headers(pairs: &[(&'static str, &str)]) -> anyhow::Result<HeaderMap> {
    pairs
        .iter()
        .map(|(name, value)| {
            Ok((
                HeaderName::from_static(name),
                HeaderValue::try_from(*value)?,
            ))
        })
        .collect()
}
