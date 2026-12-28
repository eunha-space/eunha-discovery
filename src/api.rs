//! What the provider serves: the FASP protocol to the servers registered with
//! it, and its own ActivityPub actor to everyone.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use ojak::sig::rfc9421::{self, SigningKey, VerifyingKey};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use crate::outbound::{Fetched, host_of};
use crate::servers::{Server, remote_id};
use crate::{App, queue, responses, search, signing, statistics};

/// The capabilities offered, all at version 0.1.
/// `post_search` and `post_responses` are this provider's own: the
/// specifications have neither.
const CAPABILITIES: [&str; 5] = [
    "account_search",
    "follow_recommendation",
    "data_sharing",
    "post_search",
    "post_responses",
];
const MAX_RESULTS: i64 = 100;

type Shared = State<Arc<App>>;

pub fn router(app: Arc<App>) -> Router {
    let api = Router::new()
        .route("/", get(landing_page))
        .route("/statistics", get(totals))
        .route("/registration", post(register))
        .route("/provider_info", get(provider_info))
        .route(
            "/capabilities/{id}/{version}/activation",
            post(activate).delete(activate),
        )
        .route("/data_sharing/v0/announcements", post(announce))
        .route("/account_search/v0/search", get(search_accounts))
        .route("/post_search/v0/search", get(search_posts))
        .route("/post_responses/v0/replies", get(find_replies))
        .route("/post_responses/v0/reposts", get(find_reposts))
        .route("/follow_recommendation/v0/accounts", get(recommend))
        .route("/actor", get(actor))
        .route("/inbox", post(inbox))
        .route("/outbox", get(outbox));
    let api = match app.config.base_path() {
        "" => api,
        path => Router::new().nest(path, api),
    };
    api.route("/.well-known/webfinger", get(webfinger))
        .route("/health", get(health))
        .with_state(app)
}

/// A failure of the provider's own: logged, and answered without a word
/// about it.
struct Failed(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for Failed {
    fn from(error: E) -> Self {
        Self(error.into())
    }
}

impl IntoResponse for Failed {
    fn into_response(self) -> Response {
        tracing::error!(error = %self.0, "a request failed");
        StatusCode::INTERNAL_SERVER_ERROR.into_response()
    }
}

type Answer = Result<Response, Failed>;

/// An answer signed over `@status` and `content-digest`, with the key made
/// for the server.
fn signed(server: &Server, status: StatusCode, body: Option<&Value>) -> Answer {
    let body = body.map(ToString::to_string).unwrap_or_default();
    let (seed, _) = signing::parse_ed25519(&server.private_key_pem)?;
    let digest = rfc9421::content_digest(body.as_bytes());
    let signature = rfc9421::sign_response(
        status.as_u16(),
        &digest,
        None,
        &SigningKey::Ed25519(&seed),
        signing::now(),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok((
        status,
        [
            ("content-type", "application/json".to_owned()),
            ("content-digest", digest),
            ("signature-input", signature.signature_input),
            ("signature", signature.signature),
        ],
        body,
    )
        .into_response())
}

/// An answer that says after how many seconds to ask again.
fn wait_for(mut answer: Response, seconds: u64) -> Response {
    answer.headers_mut().insert("retry-after", seconds.into());
    answer
}

/// The registered server that signed a request, or the answer to give one
/// that did not.
async fn authenticate(
    app: &App,
    method: &Method,
    uri: &OriginalUri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Result<Server, Response>, Failed> {
    let refused = |why: &str| {
        tracing::debug!(why, "refused a request");
        Ok(Err(StatusCode::UNAUTHORIZED.into_response()))
    };
    let Some(id) = signing::key_id(headers).and_then(|id| Uuid::parse_str(&id).ok()) else {
        return refused("no server's keyid");
    };
    let Some(server) = Server::find(&app.db, id).await? else {
        return refused("no such server");
    };
    if let Err(why) = signing::verify_request(
        method.as_str(),
        &target_uri(app, uri),
        headers,
        body,
        &VerifyingKey::Ed25519(&server.public_key),
        signing::now(),
    ) {
        return refused(&why);
    }
    if !server.admitted {
        return Ok(Err(signed(&server, StatusCode::FORBIDDEN, None)?));
    }
    Ok(Ok(server))
}

/// The URL a request was made to, as the server signed it: under the base
/// URL it knows, whatever proxy is in between.
fn target_uri(app: &App, uri: &OriginalUri) -> String {
    let path = uri.0.path_and_query().map_or("/", |p| p.as_str());
    format!("{}{path}", app.config.origin())
}

macro_rules! authenticated {
    ($app:expr, $method:expr, $uri:expr, $headers:expr, $body:expr) => {
        match authenticate($app, $method, $uri, $headers, $body).await? {
            Ok(server) => server,
            Err(refusal) => return Ok(refusal),
        }
    };
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Registration {
    base_url: String,
    fasp_id: String,
    public_key: String,
}

fn refusal(status: StatusCode, why: &str) -> Answer {
    Ok((status, axum::Json(json!({ "error": why }))).into_response())
}

/// `POST /registration`: a server registering itself, signed with its
/// instance actor's key. The admission policy is asked before the actor is,
/// so nobody can have the provider fetch from a host it does not serve.
async fn register(
    State(app): Shared,
    method: Method,
    uri: OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Answer {
    let Ok(registration) = serde_json::from_slice::<Registration>(&body) else {
        return refusal(StatusCode::UNPROCESSABLE_ENTITY, "not a registration");
    };
    let Some(public_key) = signing::decode_key(&registration.public_key) else {
        return refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "publicKey is not an Ed25519 key",
        );
    };
    let Some(fasp_id) = remote_id(&json!(registration.fasp_id)) else {
        return refusal(StatusCode::UNPROCESSABLE_ENTITY, "faspId cannot be used");
    };
    let Some(key_id) = signing::key_id(&headers) else {
        return refusal(StatusCode::UNAUTHORIZED, "not signed");
    };
    let (Ok(mut actor), Ok(base)) = (Url::parse(&key_id), Url::parse(&registration.base_url))
    else {
        return refusal(StatusCode::UNPROCESSABLE_ENTITY, "not a URL");
    };
    actor.set_fragment(None);
    if !app.outbound.accepts(&actor)
        || actor.origin() != base.origin()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return refusal(
            StatusCode::FORBIDDEN,
            "the key is not the server's at baseUrl",
        );
    }
    let domain = host_of(&actor);
    let Some(reference) = app.admission.admit(&domain).await? else {
        return refusal(
            StatusCode::FORBIDDEN,
            "this provider does not serve this server",
        );
    };

    if let Err(wait) = app.registrations.take(&domain, Instant::now()) {
        return Ok(wait_for(
            StatusCode::TOO_MANY_REQUESTS.into_response(),
            wait,
        ));
    }

    sqlx::query("INSERT INTO hosts (host) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(&domain)
        .execute(&app.db)
        .await?;
    let document = match app.outbound.fetch(&app.db, &actor).await? {
        Fetched::Document(document) => document,
        Fetched::Unavailable(why) | Fetched::TryAgain(why, _) => {
            tracing::warn!(domain, why, "could not fetch a registering server's actor");
            return refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "the instance actor could not be fetched",
            );
        }
    };
    // The instance's own actor, not one of its members'.
    let key = &document["publicKey"];
    let pem = (document["type"] == "Application"
        && document["id"] == actor.as_str()
        && key["id"] == key_id.as_str()
        && key["owner"] == actor.as_str())
    .then(|| key["publicKeyPem"].as_str())
    .flatten();
    let Some(pem) = pem else {
        return refusal(StatusCode::UNAUTHORIZED, "not an instance actor's key");
    };
    if let Err(why) = signing::verify_request(
        method.as_str(),
        &target_uri(&app, &uri),
        &headers,
        &body,
        &VerifyingKey::RsaPem(pem),
        signing::now(),
    ) {
        tracing::warn!(domain, why, "a registration's signature does not hold");
        return refusal(StatusCode::UNAUTHORIZED, "the signature does not hold");
    }

    // A server makes a key for each registration, so this is a copy of one.
    let replayed: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM servers WHERE public_key = $1)")
            .bind(public_key.as_slice())
            .fetch_one(&app.db)
            .await?;
    if replayed {
        return refusal(StatusCode::UNAUTHORIZED, "registered already with this key");
    }

    let private_key_pem = signing::generate_ed25519()?;
    let (_, own_public) = signing::parse_ed25519(&private_key_pem)?;
    let mut tx = app.db.begin().await?;
    // A server that registers again has forgotten what it knew of the
    // provider, so what was agreed with it is over.
    sqlx::query("DELETE FROM servers WHERE domain = $1 OR admission_ref = $2")
        .bind(&domain)
        .bind(&reference)
        .execute(&mut *tx)
        .await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO servers
            (domain, base_url, fasp_id, public_key, private_key_pem, admission_ref)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(&domain)
    .bind(registration.base_url.trim_end_matches('/'))
    .bind(&fasp_id)
    .bind(public_key.as_slice())
    .bind(&private_key_pem)
    .bind(&reference)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    tracing::info!(domain, "a server registered");
    // Unsigned: this is what tells the server the key to check answers with.
    Ok((
        StatusCode::CREATED,
        axum::Json(json!({
            "serverId": id.to_string(),
            "publicKey": signing::encode_key(&own_public),
        })),
    )
        .into_response())
}

/// `GET /provider_info`.
async fn provider_info(
    State(app): Shared,
    method: Method,
    uri: OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Answer {
    let server = authenticated!(&app, &method, &uri, &headers, &body);
    let mut info = json!({
        "name": app.config.name,
        "privacyPolicy": app.config.privacy_policy.iter()
            .map(|p| json!({ "url": p.url, "language": p.language }))
            .collect::<Vec<_>>(),
        "capabilities": CAPABILITIES.map(|id| json!({ "id": id, "version": "0.1" })),
    });
    if let Some(email) = &app.config.contact_email {
        info["contactEmail"] = json!(email);
    }
    signed(&server, StatusCode::OK, Some(&info))
}

/// `POST` and `DELETE /capabilities/:id/:version/activation`. The version is
/// the major one alone, as the spec's examples and Mastodon have it, or all
/// of it.
async fn activate(
    State(app): Shared,
    Path((capability, version)): Path<(String, String)>,
    method: Method,
    uri: OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Answer {
    let server = authenticated!(&app, &method, &uri, &headers, &body);
    if !CAPABILITIES.contains(&capability.as_str()) || !["0", "0.1"].contains(&version.as_str()) {
        return signed(&server, StatusCode::NOT_FOUND, None);
    }
    let mut tx = app.db.begin().await?;
    if method == Method::DELETE {
        sqlx::query("DELETE FROM server_capabilities WHERE server_id = $1 AND capability = $2")
            .bind(server.id)
            .bind(&capability)
            .execute(&mut *tx)
            .await?;
    } else {
        let new = sqlx::query(
            "INSERT INTO server_capabilities (server_id, capability) VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(server.id)
        .bind(&capability)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        if new && capability == "data_sharing" {
            // What it shared while this was off was not listened to.
            sqlx::query("DELETE FROM backfills WHERE server_id = $1")
                .bind(server.id)
                .execute(&mut *tx)
                .await?;
            // Not before the server has this answer.
            sqlx::query(
                "UPDATE servers SET sharing_due_at = now() + interval '1 second',
                        sharing_failures = 0 WHERE id = $1",
            )
            .bind(server.id)
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    signed(&server, StatusCode::NO_CONTENT, None)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Announcement {
    source: Value,
    category: String,
    event_type: Option<String>,
    object_uris: Vec<String>,
    #[serde(default)]
    more_objects_available: bool,
}

/// `POST /data_sharing/v0/announcements`.
async fn announce(
    State(app): Shared,
    method: Method,
    uri: OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Answer {
    let server = authenticated!(&app, &method, &uri, &headers, &body);
    let invalid = || signed(&server, StatusCode::UNPROCESSABLE_ENTITY, None);
    let Ok(announcement) = serde_json::from_slice::<Announcement>(&body) else {
        return invalid();
    };
    let uris = &announcement.object_uris;
    if !["account", "content"].contains(&announcement.category.as_str()) || uris.len() > 1000 {
        return invalid();
    }
    // A deletion is heeded even from a server that has data sharing off.
    if announcement.event_type.as_deref() == Some("delete") {
        queue::deleted(&app, uris, &server.domain).await?;
        return signed(&server, StatusCode::NO_CONTENT, None);
    }
    if !server.enabled(&app.db, "data_sharing").await? {
        return signed(&server, StatusCode::NO_CONTENT, None);
    }
    match announcement.event_type.as_deref() {
        Some("update") => queue::changed(&app, uris).await?,
        Some("new") => queue::discover(&app, uris, queue::Priority::New).await?,
        // Not subscribed to.
        Some("trending") => {}
        Some(_) => return invalid(),
        None => {
            let Some(id) = remote_id(&announcement.source["backfillRequest"]["id"]) else {
                return invalid();
            };
            queue::discover(&app, uris, queue::Priority::Backfill).await?;
            sqlx::query(
                "INSERT INTO backfills AS b (server_id, category, remote_id, received, more)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (server_id, category) DO UPDATE
                    SET received = b.received + EXCLUDED.received, more = EXCLUDED.more
                  WHERE b.remote_id = EXCLUDED.remote_id",
            )
            .bind(server.id)
            .bind(&announcement.category)
            .bind(id)
            .bind(uris.len() as i32)
            .bind(announcement.more_objects_available)
            .execute(&app.db)
            .await?;
            if announcement.more_objects_available {
                sqlx::query("UPDATE servers SET sharing_due_at = now() WHERE id = $1")
                    .bind(server.id)
                    .execute(&app.db)
                    .await?;
            }
        }
    }
    signed(&server, StatusCode::NO_CONTENT, None)
}

#[derive(Deserialize)]
struct SearchParams {
    term: Option<String>,
    limit: Option<String>,
    language: Option<String>,
    offset: Option<String>,
}

/// `GET /account_search/v0/search`.
async fn search_accounts(
    State(app): Shared,
    method: Method,
    uri: OriginalUri,
    headers: HeaderMap,
    Query(params): Query<SearchParams>,
    body: Bytes,
) -> Answer {
    let server = authenticated!(&app, &method, &uri, &headers, &body);
    search(&app, &server, "account_search", params).await
}

/// `GET /post_search/v0/search`: as account search, with the URIs of posts.
async fn search_posts(
    State(app): Shared,
    method: Method,
    uri: OriginalUri,
    headers: HeaderMap,
    Query(params): Query<SearchParams>,
    body: Bytes,
) -> Answer {
    let server = authenticated!(&app, &method, &uri, &headers, &body);
    search(&app, &server, "post_search", params).await
}

/// Answers a search of either kind. What is searched for is neither logged
/// nor kept.
async fn search(app: &App, server: &Server, capability: &str, params: SearchParams) -> Answer {
    if !server.enabled(&app.db, capability).await? {
        return signed(server, StatusCode::FORBIDDEN, None);
    }
    if let Err(wait) = app.searches.take(&server.id.to_string(), Instant::now()) {
        tracing::warn!(domain = server.domain, "searches too often");
        let refusal = signed(server, StatusCode::TOO_MANY_REQUESTS, None)?;
        return Ok(wait_for(refusal, wait));
    }
    let Some(term) = params.term.filter(|t| !t.trim().is_empty()) else {
        return signed(server, StatusCode::UNPROCESSABLE_ENTITY, None);
    };
    let Some((limit, offset)) = page(params.limit, params.offset) else {
        return signed(server, StatusCode::UNPROCESSABLE_ENTITY, None);
    };
    let language = params.language.filter(|l| !l.is_empty());
    let language_range = language.as_deref();
    let found = match capability {
        "post_search" => search::posts(&app.db, &term, language_range, limit + 1, offset).await?,
        _ => search::accounts(&app.db, &term, language_range, limit + 1, offset).await?,
    };
    let mut asked = vec![("term", term.as_str())];
    asked.extend(language_range.map(|language| ("language", language)));
    let path = format!("{capability}/v0/search");
    one_page(app, server, &path, &asked, found, limit, offset)
}

/// How many results are wanted, and after how many; `None` when that is not
/// to be understood.
fn page(limit: Option<String>, offset: Option<String>) -> Option<(i64, i64)> {
    let number = |value: Option<String>, least: i64, default: i64| match value {
        None => Some(default),
        Some(value) => value.parse::<i64>().ok().filter(|n| *n >= least),
    };
    Some((
        number(limit, 1, 20)?.min(MAX_RESULTS),
        number(offset, 0, 0)?,
    ))
}

/// The page of `found` after `offset`, and where the next one is. One more
/// than `limit` was looked for, which tells whether there is one.
fn one_page(
    app: &App,
    server: &Server,
    path: &str,
    asked: &[(&str, &str)],
    mut found: Vec<String>,
    limit: i64,
    offset: i64,
) -> Answer {
    let more = found.len() as i64 > limit;
    found.truncate(limit as usize);
    let mut response = signed(server, StatusCode::OK, Some(&json!(found)))?;
    if more {
        let mut next = Url::parse(&format!("{}/{path}", app.config.base_url))?;
        next.query_pairs_mut()
            .extend_pairs(asked)
            .append_pair("limit", &limit.to_string())
            .append_pair("offset", &offset.saturating_add(limit).to_string());
        response
            .headers_mut()
            .insert("link", format!("<{next}>; rel=\"next\"").parse()?);
    }
    Ok(response)
}

#[derive(Deserialize)]
struct ResponseParams {
    uri: Option<String>,
    limit: Option<String>,
    offset: Option<String>,
}

/// `GET /post_responses/v0/replies`.
async fn find_replies(
    State(app): Shared,
    method: Method,
    uri: OriginalUri,
    headers: HeaderMap,
    Query(params): Query<ResponseParams>,
    body: Bytes,
) -> Answer {
    let server = authenticated!(&app, &method, &uri, &headers, &body);
    find_responses(&app, &server, "replies", params).await
}

/// `GET /post_responses/v0/reposts`.
async fn find_reposts(
    State(app): Shared,
    method: Method,
    uri: OriginalUri,
    headers: HeaderMap,
    Query(params): Query<ResponseParams>,
    body: Bytes,
) -> Answer {
    let server = authenticated!(&app, &method, &uri, &headers, &body);
    find_responses(&app, &server, "reposts", params).await
}

/// Answers what replies to or reposts a post. Which post was asked about is
/// neither logged nor kept.
async fn find_responses(app: &App, server: &Server, kind: &str, params: ResponseParams) -> Answer {
    if !server.enabled(&app.db, "post_responses").await? {
        return signed(server, StatusCode::FORBIDDEN, None);
    }
    if let Err(wait) = app.lookups.take(&server.id.to_string(), Instant::now()) {
        tracing::warn!(domain = server.domain, "asks about posts too often");
        let refusal = signed(server, StatusCode::TOO_MANY_REQUESTS, None)?;
        return Ok(wait_for(refusal, wait));
    }
    let post = params
        .uri
        .filter(|uri| !uri.is_empty() && !uri.contains('\0'));
    let (Some(post), Some((limit, offset))) = (post, page(params.limit, params.offset)) else {
        return signed(server, StatusCode::UNPROCESSABLE_ENTITY, None);
    };
    let found = match kind {
        "replies" => responses::replies(&app.db, &post, limit + 1, offset).await?,
        _ => responses::reposts(&app.db, &post, limit + 1, offset).await?,
    };
    let path = format!("post_responses/v0/{kind}");
    one_page(app, server, &path, &[("uri", &post)], found, limit, offset)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecommendParams {
    account_uri: Option<String>,
}

/// `GET /follow_recommendation/v0/accounts`: nobody yet.
async fn recommend(
    State(app): Shared,
    method: Method,
    uri: OriginalUri,
    headers: HeaderMap,
    Query(params): Query<RecommendParams>,
    body: Bytes,
) -> Answer {
    let server = authenticated!(&app, &method, &uri, &headers, &body);
    if !server.enabled(&app.db, "follow_recommendation").await? {
        return signed(&server, StatusCode::FORBIDDEN, None);
    }
    if params.account_uri.is_none_or(|a| a.trim().is_empty()) {
        return signed(&server, StatusCode::UNPROCESSABLE_ENTITY, None);
    }
    signed(&server, StatusCode::OK, Some(&json!([])))
}

/// What the provider signs its fetches as.
async fn actor(State(app): Shared) -> Response {
    let base = &app.config.base_url;
    activity_json(&json!({
        "@context": ["https://www.w3.org/ns/activitystreams", "https://w3id.org/security/v1"],
        "id": format!("{base}/actor"),
        "type": "Application",
        "inbox": format!("{base}/inbox"),
        "outbox": format!("{base}/outbox"),
        "preferredUsername": USERNAME,
        "name": app.config.name,
        "url": base,
        "manuallyApprovesFollowers": true,
        "discoverable": false,
        "indexable": false,
        "publicKey": {
            "id": format!("{base}/actor#main-key"),
            "owner": format!("{base}/actor"),
            "publicKeyPem": app.actor_public_key_pem,
        },
    }))
}

const USERNAME: &str = "discovery";

fn activity_json(document: &Value) -> Response {
    (
        [("content-type", "application/activity+json; charset=utf-8")],
        document.to_string(),
    )
        .into_response()
}

/// Received, and discarded.
async fn inbox() -> StatusCode {
    StatusCode::ACCEPTED
}

async fn outbox(State(app): Shared) -> Response {
    activity_json(&json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{}/outbox", app.config.base_url),
        "type": "OrderedCollection",
        "totalItems": 0,
        "orderedItems": [],
    }))
}

#[derive(Deserialize)]
struct WebfingerParams {
    resource: Option<String>,
}

async fn webfinger(State(app): Shared, Query(params): Query<WebfingerParams>) -> Response {
    let Some(resource) = params.resource else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let subject = format!("acct:{USERNAME}@{}", app.config.authority());
    let actor = format!("{}/actor", app.config.base_url);
    if !resource.eq_ignore_ascii_case(&subject) && resource != actor {
        return StatusCode::NOT_FOUND.into_response();
    }
    (
        [("content-type", "application/jrd+json; charset=utf-8")],
        json!({
            "subject": subject,
            "aliases": [actor],
            "links": [{ "rel": "self", "type": "application/activity+json", "href": actor }],
        })
        .to_string(),
    )
        .into_response()
}

/// The page for people, if the configuration has one.
async fn landing_page(State(app): Shared) -> Response {
    let Some(html) = app.landing_page.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; \
                 img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ),
        ],
        html,
    )
        .into_response()
}

/// How long a count of the index is answered with.
const STATISTICS_FOR: Duration = Duration::from_secs(60);

/// How much is indexed, and has been. Counted once a minute, however many ask.
async fn totals(State(app): Shared) -> Answer {
    if !app.config.public_statistics {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    let mut last = app.statistics.lock().await;
    let fresh = last
        .as_ref()
        .filter(|(at, _)| at.elapsed() < STATISTICS_FOR)
        .map(|(_, totals)| totals.clone());
    let totals = match fresh {
        Some(totals) => totals,
        None => {
            let totals = statistics::read(&app.db, &app.config.statistics_time_zone).await?;
            *last = Some((Instant::now(), totals.clone()));
            totals
        }
    };
    Ok((
        [(header::CACHE_CONTROL, "public, max-age=60")],
        axum::Json(totals),
    )
        .into_response())
}

async fn health(State(app): Shared) -> Answer {
    sqlx::query("SELECT 1").execute(&app.db).await?;
    Ok("ok".into_response())
}
