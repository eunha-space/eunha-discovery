//! A provider against a database of its own, and a fediverse for it: one
//! listener that is every host the provider is told to reach there, serving
//! documents and the FASP API of the servers that register.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use eunha_discovery::config::{Admission, Fetch, PrivacyPolicy};
use eunha_discovery::{App, Config, signing};
use ojak::sig::rfc9421::{self, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sqlx::{Connection as _, PgPool};

/// The key every instance actor here has: making one takes seconds unoptimized.
pub static RSA: LazyLock<(String, String)> = LazyLock::new(|| {
    ojak::sig::signature::generate_rsa_keypair(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng))
        .unwrap()
});

pub fn in_database(url: &str, name: &str) -> String {
    let (base, query) = url.split_once('?').unwrap_or((url, ""));
    let base = &base[..base.rfind('/').unwrap()];
    format!("{base}/{name}?{query}")
}

/// A new, empty database in the test cluster, as the docs say to make one.
pub async fn new_database(prefix: &str) -> String {
    let admin = std::env::var("DATABASE_URL").expect("DATABASE_URL; run ops/test.sh");
    let name = format!("{prefix}_{}", uuid::Uuid::new_v4().simple());
    let mut db = sqlx::PgConnection::connect(&admin).await.unwrap();
    sqlx::query(&format!(
        "CREATE DATABASE {name} TEMPLATE template0 ENCODING 'UTF8'
         LOCALE_PROVIDER builtin BUILTIN_LOCALE 'C.UTF-8' LOCALE 'C'"
    ))
    .execute(&mut db)
    .await
    .unwrap();
    in_database(&admin, &name)
}

/// Waits for something to become true.
pub async fn eventually<F, Fut>(what: &str, seconds: u64, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    for _ in 0..seconds * 10 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("not within {seconds}s: {what}");
}

pub struct Provider {
    pub app: Arc<App>,
    pub base: String,
    /// The path and the status of every request answered.
    pub answered: Arc<Mutex<Vec<(String, u16)>>>,
}

impl Provider {
    /// Starts one that reaches `routes`; with its workers, or for the test to
    /// drive them.
    pub async fn start(
        admission: Admission,
        routes: HashMap<String, String>,
        workers: bool,
    ) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        // Under a path, which every request has to be made and signed with.
        let base = format!("http://{}/fasp", listener.local_addr().unwrap());
        let page = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(page.path(), "<!doctype html><title>은하</title>").unwrap();
        let app = App::new(Config {
            base_url: base.clone(),
            bind_address: String::new(),
            database_url: new_database("discovery").await,
            name: "Test discovery".into(),
            contact_email: Some("discovery@example.com".into()),
            privacy_policy: vec![PrivacyPolicy {
                url: "https://example.com/privacy".into(),
                language: "en".into(),
            }],
            landing_page: Some(page.path().to_owned()),
            public_statistics: true,
            statistics_time_zone: "Asia/Seoul".to_owned(),
            admission,
            fetch: Fetch {
                workers: 2,
                host_interval_ms: 0,
                allowed_private_networks: vec!["127.0.0.0/8".into()],
            },
            test_routes: routes,
        })
        .await
        .unwrap();
        let answered: Arc<Mutex<Vec<(String, u16)>>> = Arc::default();
        let log = answered.clone();
        let router = eunha_discovery::api::router(app.clone()).layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let log = log.clone();
                async move {
                    let path = request.uri().path().to_owned();
                    let response = next.run(request).await;
                    log.lock().unwrap().push((path, response.status().as_u16()));
                    response
                }
            },
        ));
        tokio::spawn(async move { axum::serve(listener, router).await });
        if workers {
            tokio::spawn(app.spawn_workers().join_all());
        }
        Self {
            app,
            base,
            answered,
        }
    }

    pub fn db(&self) -> &PgPool {
        &self.app.db
    }

    /// Fetches everything that is due.
    pub async fn drain(&self) {
        while eunha_discovery::queue::work(&self.app).await.unwrap() {}
    }

    pub async fn count(&self, table: &str) -> i64 {
        sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(self.db())
            .await
            .unwrap()
    }
}

#[derive(Debug, Clone)]
pub struct Call {
    pub host: String,
    pub path: String,
    pub body: Value,
}

#[derive(Default)]
pub struct Inner {
    pub documents: HashMap<String, (u16, Value)>,
    pub hits: HashMap<String, usize>,
    /// Hosts that take draft-cavage signatures alone.
    pub cavage_only: HashSet<String>,
    /// What the provider called on the servers' FASP APIs, its signature
    /// checked.
    pub calls: Vec<Call>,
    /// By host: the server's seed, and the provider's key for it.
    pub servers: HashMap<String, ([u8; 32], [u8; 32])>,
    /// How long to take over each fetch.
    pub delay: Duration,
    /// The provider's own actor's key.
    pub provider_pem: String,
}

#[derive(Clone)]
pub struct World {
    pub address: String,
    pub inner: Arc<Mutex<Inner>>,
}

impl World {
    pub async fn new() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let world = Self {
            address: listener.local_addr().unwrap().to_string(),
            inner: Arc::default(),
        };
        let router = axum::Router::new()
            .fallback(serve)
            .with_state(world.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        world
    }

    pub fn routes(&self, hosts: &[&str]) -> HashMap<String, String> {
        hosts
            .iter()
            .map(|h| ((*h).to_owned(), self.address.clone()))
            .collect()
    }

    pub fn put(&self, document: Value) -> String {
        let id = document["id"].as_str().unwrap().to_owned();
        self.inner
            .lock()
            .unwrap()
            .documents
            .insert(id.clone(), (200, document));
        id
    }

    pub fn answer(&self, uri: &str, status: u16) {
        self.inner
            .lock()
            .unwrap()
            .documents
            .insert(uri.to_owned(), (status, Value::Null));
    }

    pub fn actor(&self, host: &str, name: &str, more: Value) -> String {
        let mut actor = json!({
            "id": format!("https://{host}/users/{name}"), "type": "Person",
            "preferredUsername": name, "name": name, "discoverable": true, "indexable": true,
        });
        actor
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        self.put(actor)
    }

    pub fn note(&self, author: &str, id: &str, language: &str, more: Value) -> String {
        let mut note = json!({
            "id": format!("{author}/statuses/{id}"), "type": "Note", "attributedTo": author,
            "to": "https://www.w3.org/ns/activitystreams#Public",
            "published": time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339).unwrap(),
            "content": "hello", "contentMap": { language: "hello" },
        });
        note.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        self.put(note)
    }

    /// Has `host` answer WebFinger for `name` at `domain`: with a document, or
    /// with where to ask instead.
    pub fn finger(&self, host: &str, name: &str, domain: &str, status: u16, answer: Value) {
        let url = format!("https://{host}/.well-known/webfinger?resource=acct%3A{name}%40{domain}");
        self.inner
            .lock()
            .unwrap()
            .documents
            .insert(url, (status, answer));
    }

    pub fn hits(&self, uri: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .hits
            .get(uri)
            .copied()
            .unwrap_or(0)
    }

    pub fn calls(&self) -> Vec<Call> {
        self.inner.lock().unwrap().calls.clone()
    }
}

async fn serve(
    axum::extract::State(world): axum::extract::State<World>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let host = headers["host"].to_str().unwrap().to_owned();
    let url = format!("https://{host}{}", uri.path_and_query().unwrap());
    let slow = (method == Method::GET).then(|| {
        let inner = world.inner.lock().unwrap();
        (inner.delay, inner.documents.get(&url).cloned())
    });
    let document = match slow {
        // As it was when asked for, however long the answer takes.
        Some((delay, document)) => {
            tokio::time::sleep(delay).await;
            document
        }
        None => None,
    };
    let mut inner = world.inner.lock().unwrap();
    if method == Method::POST {
        let (seed, provider) = inner.servers[&host];
        if signing::verify_request(
            "POST",
            &url,
            &headers,
            &body,
            &VerifyingKey::Ed25519(&provider),
            signing::now(),
        )
        .is_err()
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        inner.calls.push(Call {
            host,
            path: uri.path().to_owned(),
            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
        });
        let (status, answer) = match uri.path() {
            "/api/fasp/data_sharing/v0/event_subscriptions" => {
                (201, json!({"subscription": {"id": 1}}).to_string())
            }
            "/api/fasp/data_sharing/v0/backfill_requests" => {
                (201, json!({"backfillRequest": {"id": "7"}}).to_string())
            }
            _ => (204, String::new()),
        };
        let digest = rfc9421::content_digest(answer.as_bytes());
        let signed = rfc9421::sign_response(
            status,
            &digest,
            None,
            &SigningKey::Ed25519(&seed),
            signing::now(),
        )
        .unwrap();
        return (
            StatusCode::from_u16(status).unwrap(),
            [
                ("content-digest", digest),
                ("signature-input", signed.signature_input),
                ("signature", signed.signature),
            ],
            answer,
        )
            .into_response();
    }
    *inner.hits.entry(url.clone()).or_default() += 1;
    let is_rfc9421 = headers.contains_key("signature-input");
    // Every fetch is signed, whichever way, and by the provider's actor.
    if !inner.provider_pem.is_empty() && uri.path() != "/.well-known/webfinger" {
        let fields: Vec<(&str, &str)> = headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.to_str().unwrap()))
            .collect();
        let field = |name: &str| headers[name].to_str().unwrap();
        if is_rfc9421 {
            rfc9421::verify_request(
                "GET",
                &url,
                field("signature-input"),
                field("signature"),
                None,
                b"",
                &fields,
                &VerifyingKey::RsaPem(&inner.provider_pem),
            )
            .unwrap();
        } else {
            ojak::sig::signature::verify_request(
                "GET",
                uri.path(),
                &fields,
                b"",
                &inner.provider_pem,
            )
            .unwrap();
        }
    }
    if inner.cavage_only.contains(&host) && is_rfc9421 {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match document {
        Some((200, document)) => (
            [("content-type", "application/activity+json")],
            document.to_string(),
        )
            .into_response(),
        Some((status, Value::String(location))) => (
            StatusCode::from_u16(status).unwrap(),
            [("location", location)],
        )
            .into_response(),
        Some((status, _)) => StatusCode::from_u16(status).unwrap().into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// A server registered with a provider, which can call it.
pub struct Server {
    pub host: String,
    pub id: String,
    pub base: String,
    pub seed: [u8; 32],
    pub provider: [u8; 32],
}

pub struct Answer {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Value,
}

/// Posts a registration for `host` signed with the key of `actor`.
pub async fn post_registration(
    provider: &Provider,
    host: &str,
    key_id: &str,
    seed_pem: &str,
    created: i64,
) -> Answer {
    let (_, public) = signing::parse_ed25519(seed_pem).unwrap();
    let body = json!({
        "baseUrl": format!("https://{host}/api/fasp"),
        "faspId": "42",
        "publicKey": signing::encode_key(&public),
    })
    .to_string();
    let url = format!("{}/registration", provider.base);
    let signed = rfc9421::sign_request(
        "POST",
        &url,
        Some(body.as_bytes()),
        key_id,
        &SigningKey::RsaPem(&RSA.0),
        created,
    )
    .unwrap();
    send(
        "POST",
        &url,
        vec![
            ("content-digest", signed.content_digest.unwrap()),
            ("signature-input", signed.signature_input),
            ("signature", signed.signature),
        ],
        body,
    )
    .await
    .1
}

pub fn instance_actor(world: &World, host: &str) {
    world.put(json!({
        "id": format!("https://{host}/actor"), "type": "Application",
        "preferredUsername": host,
        "publicKey": {
            "id": format!("https://{host}/actor#main-key"),
            "owner": format!("https://{host}/actor"),
            "publicKeyPem": RSA.1,
        },
    }));
}

/// Registers a server at `host`, with nothing activated.
pub async fn register(provider: &Provider, world: &World, host: &str) -> Server {
    instance_actor(world, host);
    let pem = signing::generate_ed25519().unwrap();
    let (seed, _) = signing::parse_ed25519(&pem).unwrap();
    let key_id = format!("https://{host}/actor#main-key");
    let answer = post_registration(provider, host, &key_id, &pem, signing::now()).await;
    assert_eq!(answer.status, 201, "{}", answer.body);
    let key = signing::decode_key(answer.body["publicKey"].as_str().unwrap()).unwrap();
    world
        .inner
        .lock()
        .unwrap()
        .servers
        .insert(host.to_owned(), (seed, key));
    Server {
        host: host.to_owned(),
        id: answer.body["serverId"].as_str().unwrap().to_owned(),
        base: provider.base.clone(),
        seed,
        provider: key,
    }
}

impl Server {
    /// Makes a signed call, and checks that a signed answer is what it gets.
    pub async fn call(&self, method: &str, path: &str, body: Value) -> Answer {
        let body = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        let (raw, answer) = self
            .call_as(&self.id, method, path, body, signing::now())
            .await;
        signing::verify_response(answer.status, &answer.headers, &raw, &self.provider)
            .unwrap_or_else(|e| panic!("{path} answered {}: {e}", answer.status));
        answer
    }

    pub async fn call_as(
        &self,
        key_id: &str,
        method: &str,
        path: &str,
        body: String,
        created: i64,
    ) -> (Bytes, Answer) {
        let url = format!("{}{path}", self.base);
        let signed = rfc9421::sign_request(
            method,
            &url,
            Some(body.as_bytes()),
            key_id,
            &SigningKey::Ed25519(&self.seed),
            created,
        )
        .unwrap();
        send(
            method,
            &url,
            vec![
                ("content-digest", signed.content_digest.unwrap()),
                ("signature-input", signed.signature_input),
                ("signature", signed.signature),
            ],
            body,
        )
        .await
    }

    pub async fn activate(&self, capability: &str) {
        let path = format!("/capabilities/{capability}/0/activation");
        assert_eq!(self.call("POST", &path, Value::Null).await.status, 204);
    }

    pub async fn announce(&self, category: &str, event: &str, uris: &[&str]) {
        let answer = self
            .call(
                "POST",
                "/data_sharing/v0/announcements",
                json!({
                    "source": {"subscription": {"id": "1"}},
                    "category": category, "eventType": event, "objectUris": uris,
                }),
            )
            .await;
        assert_eq!(answer.status, 204);
    }

    pub async fn search(&self, term: &str) -> Vec<String> {
        self.search_with(term, &[]).await
    }

    pub async fn search_with(&self, term: &str, more: &[(&str, &str)]) -> Vec<String> {
        self.find("account_search", term, more).await
    }

    pub async fn posts(&self, term: &str, more: &[(&str, &str)]) -> Vec<String> {
        self.find("post_search", term, more).await
    }

    async fn find(&self, capability: &str, term: &str, more: &[(&str, &str)]) -> Vec<String> {
        let mut url = url::Url::parse(&format!("https://x/{capability}/v0/search")).unwrap();
        url.query_pairs_mut()
            .append_pair("term", term)
            .extend_pairs(more);
        let path = &url[url::Position::BeforePath..];
        let answer = self.call("GET", path, Value::Null).await;
        assert_eq!(answer.status, 200);
        serde_json::from_value(answer.body).unwrap()
    }
}

pub async fn send(
    method: &str,
    url: &str,
    headers: Vec<(&'static str, String)>,
    body: String,
) -> (Bytes, Answer) {
    let client = ojak::client::Client::new(ojak::client::ClientConfig {
        allow_private: vec!["127.0.0.0/8".parse().unwrap()],
        ..Default::default()
    })
    .unwrap();
    let mut request = client
        .request(method.parse().unwrap(), &url.parse().unwrap())
        .unwrap();
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = request.body(body).send().await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let raw = Bytes::from(response.bytes(1 << 20).await.unwrap());
    let body = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    (
        raw,
        Answer {
            status,
            headers,
            body,
        },
    )
}
