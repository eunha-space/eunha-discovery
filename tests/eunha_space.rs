//! What is particular to Eunha Space: the admission policy that reads its
//! control plane's database, and the whole loop with the eunha it runs. Run
//! with `ops/test.sh`.

// `[uri.clone()]` reads as what it is, a list of one.
#![allow(clippy::cloned_ref_to_slice_refs)]

mod common;

use std::collections::HashMap;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use common::*;
use eunha_discovery::config::Admission;
use eunha_discovery::{servers, signing};
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

/// The part of Eunha Space's control plane the policy reads, with an instance
/// at each domain, and its URL for the role the provider is given. Only the
/// columns the role is granted, and one it is not, which holds credentials:
/// Eunha Space's own tests check the grants against its real schema.
async fn control_plane(domains: &[&str]) -> (PgPool, String) {
    let url = new_database("control").await;
    let db = PgPool::connect(&url).await.unwrap();
    sqlx::raw_sql(
        "CREATE TABLE tenants (
             id uuid PRIMARY KEY,
             domain text NOT NULL UNIQUE,
             desired_state text NOT NULL,
             lifecycle_state text NOT NULL
         );
         CREATE TABLE tenant_configuration (
             tenant_id uuid PRIMARY KEY REFERENCES tenants (id),
             limited_federation_mode boolean NOT NULL DEFAULT false,
             database_url text NOT NULL
         )",
    )
    .execute(&db)
    .await
    .unwrap();
    for domain in domains {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO tenants (id, domain, desired_state, lifecycle_state)
             VALUES ($1, $2, 'running', 'ready')",
        )
        .bind(id)
        .bind(domain)
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO tenant_configuration (tenant_id, database_url)
             VALUES ($1, 'postgresql://x')",
        )
        .bind(id)
        .execute(&db)
        .await
        .unwrap();
    }
    // The role is the cluster's: another test may have made it, or be at it.
    static ROLE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _alone = ROLE.lock().await;
    let grants = include_str!("../ops/eunha-space-admission-role.sql");
    let _ = sqlx::raw_sql("CREATE ROLE discovery_admission LOGIN")
        .execute(&db)
        .await;
    sqlx::raw_sql(&grants.replace("CREATE ROLE discovery_admission LOGIN;", ""))
        .execute(&db)
        .await
        .unwrap();
    (db, url.replace("postgres@", "discovery_admission@"))
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn admits_the_instances_that_run_and_federate_freely() {
    let world = World::new().await;
    let hosts = ["one.example", "moved.example", "other.example"];
    let (control, database_url) = control_plane(&hosts[..1]).await;
    // All the role can read, and it can write nothing.
    let role = PgPool::connect(&database_url).await.unwrap();
    for refused in [
        "SELECT database_url FROM tenant_configuration",
        "SELECT * FROM tenant_configuration",
        "UPDATE tenants SET domain = domain",
    ] {
        assert!(sqlx::query(refused).execute(&role).await.is_err());
    }

    let provider = Provider::start(
        Admission::EunhaSpace { database_url },
        world.routes(&hosts),
        false,
    )
    .await;
    world.inner.lock().unwrap().provider_pem = provider.app.actor_public_key_pem.clone();
    let set = async |sql: &'static str| {
        sqlx::raw_sql(sql).execute(&control).await.unwrap();
    };
    let status = async |host: &str| {
        instance_actor(&world, host);
        let pem = signing::generate_ed25519().unwrap();
        let key = format!("https://{host}/actor#main-key");
        post_registration(&provider, host, &key, &pem, signing::now())
            .await
            .status
    };
    assert_eq!(status("other.example").await, 403);
    for (off, on) in [
        (
            "UPDATE tenant_configuration SET limited_federation_mode = true",
            "UPDATE tenant_configuration SET limited_federation_mode = false",
        ),
        (
            "UPDATE tenants SET desired_state = 'disabled'",
            "UPDATE tenants SET desired_state = 'running'",
        ),
        (
            "UPDATE tenants SET lifecycle_state = 'retained'",
            "UPDATE tenants SET lifecycle_state = 'ready'",
        ),
    ] {
        set(off).await;
        assert_eq!(status("one.example").await, 403, "{off}");
        set(on).await;
        assert_eq!(status("one.example").await, 201, "{on}");
    }

    // Registered, and then limiting its federation: out of the index at once.
    let mut one = register(&provider, &world, "one.example").await;
    one.activate("account_search").await;
    one.activate("data_sharing").await;
    let alice = world.actor("one.example", "alice", json!({}));
    one.announce("account", "new", &[&alice]).await;
    provider.drain().await;
    assert_eq!(one.search("alice").await, [alice]);
    set("UPDATE tenant_configuration SET limited_federation_mode = true").await;
    servers::review(&provider.app).await.unwrap();
    assert_eq!(provider.count("accounts").await, 0);
    let refused = one.call("GET", "/provider_info", Value::Null).await;
    assert_eq!(refused.status, 403);
    assert!(!servers::share(&provider.app).await.unwrap());

    // Back, at another domain: asked for everything again, there.
    set(
        "UPDATE tenant_configuration SET limited_federation_mode = false;
         UPDATE tenants SET domain = 'moved.example'",
    )
    .await;
    servers::review(&provider.app).await.unwrap();
    {
        let mut inner = world.inner.lock().unwrap();
        let keys = inner.servers["one.example"];
        inner.servers.insert("moved.example".into(), keys);
    }
    one.host = "moved.example".into();
    assert_eq!(
        one.call("GET", "/provider_info", Value::Null).await.status,
        200
    );
    assert!(servers::share(&provider.app).await.unwrap());
    let calls = world.calls();
    assert_eq!(calls.len(), 4);
    assert!(calls.iter().all(|c| c.host == "moved.example"));
}

/// eunha, as a process, with a database of its own.
struct Eunha {
    directory: tempfile::TempDir,
    db: PgPool,
    domain: &'static str,
    port: u16,
    server: Option<tokio::process::Child>,
}

impl Eunha {
    async fn new(domain: &'static str) -> Self {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap()
            .port();
        let database_url = new_database("eunha").await;
        let eunha = Self {
            directory: tempfile::tempdir().unwrap(),
            db: PgPool::connect(&database_url).await.unwrap(),
            domain,
            port,
            server: None,
        };
        eunha.configure(&database_url);
        eunha.run(&["migrate"]).await;
        eunha
    }

    fn configure(&self, database_url: &str) {
        let key = p256::SecretKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let private = URL_SAFE_NO_PAD.encode(key.to_bytes());
        let public = URL_SAFE_NO_PAD.encode(key.public_key().to_encoded_point(false).as_bytes());
        let redis = std::env::var("REDIS_URL").expect("REDIS_URL; run ops/test.sh");
        let (domain, port) = (self.domain, self.port);
        std::fs::write(
            self.directory.path().join("config.toml"),
            format!(
                r#"
database_url = "{database_url}"
redis_url = "{redis}"
redis_key_prefix = "{}"
bind_address = "127.0.0.1:{port}"
allowed_private_networks = ["127.0.0.0/8"]
software_update_url = ""

[active_record_encryption]
primary_key = "a-primary-key-for-this-test-alone"
key_derivation_salt = "a-salt-for-this-test-alone"

[media_storage]
bucket = "none"
region = "auto"
endpoint = "http://127.0.0.1:9"
access_key_id = "none"
secret_access_key = "none"
base_url = "https://media.example"

[instance]
domain = "{domain}"
vapid_private_key = "{private}"
vapid_public_key = "{public}"
"#,
                Uuid::new_v4().simple()
            ),
        )
        .unwrap();
    }

    /// What Eunha Space's control plane adds to an instance's file.
    fn declare(&self, provider: &str) {
        let path = self.directory.path().join("config.toml");
        let config = std::fs::read_to_string(&path).unwrap()
            + &format!(
                r#"experimental_features = ["fasp"]

[[instance.fasp.providers]]
base_url = "{provider}"
name = "Eunha Space discovery"
capabilities = ["account_search", "follow_recommendation", "data_sharing", "post_search", "post_responses"]
"#
            );
        std::fs::write(path, config).unwrap();
    }

    fn command(&self) -> tokio::process::Command {
        let binary = std::env::var("EUNHA_BIN").expect("EUNHA_BIN; run ops/test.sh");
        let mut command = tokio::process::Command::new(binary);
        // `config.toml` alone: what is in the environment for the tests is
        // not for it.
        command
            .current_dir(self.directory.path())
            .env_remove("DATABASE_URL")
            .env_remove("REDIS_URL")
            .kill_on_drop(true);
        command
    }

    async fn run(&self, arguments: &[&str]) {
        let output = self.command().args(arguments).output().await.unwrap();
        assert!(
            output.status.success(),
            "eunha {arguments:?}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("log")).unwrap_or_default()
    }

    async fn start(&mut self) {
        let log = std::fs::File::create(self.directory.path().join("log")).unwrap();
        self.server = Some(
            self.command()
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap(),
        );
        for _ in 0..300 {
            if tokio::net::TcpStream::connect(("127.0.0.1", self.port))
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("eunha did not start: {}", self.log());
    }

    /// An account with a token to act as it, made as eunha's own tests make
    /// one: `eunha accounts create` asks the DNS about its e-mail address.
    async fn member(&self, name: &str, shown: &str, discoverable: bool) -> String {
        let token = Uuid::new_v4().simple().to_string();
        sqlx::query(
            "WITH account AS (
                INSERT INTO accounts
                    (username, display_name, note, url, uri, public_key, inbox_url,
                     outbox_url, shared_inbox_url, discoverable, indexable, id_scheme,
                     created_at, updated_at)
                VALUES ($1, $2, '', $3 || '/@' || $1, $3 || '/users/' || $1, $4,
                        $3 || '/users/' || $1 || '/inbox', $3 || '/users/' || $1 || '/outbox',
                        '', $5, $5, 0, now(), now())
                RETURNING id
             ), stats AS (
                INSERT INTO account_stats (account_id, created_at, updated_at)
                SELECT id, now(), now() FROM account
             ), member AS (
                INSERT INTO users (account_id, email, encrypted_password, confirmed_at, approved,
                                   created_at, updated_at)
                SELECT id, $1 || '@example.com', 'none', now(), true, now(), now() FROM account
                RETURNING id
             ), app AS (
                INSERT INTO oauth_applications (name, uid, secret, redirect_uri, scopes)
                VALUES ('test', $6, $6, 'urn:ietf:wg:oauth:2.0:oob', 'read write') RETURNING id
             )
             INSERT INTO oauth_access_tokens
                (application_id, resource_owner_id, token, scopes, created_at)
             SELECT app.id, member.id, $6, 'read write', now() FROM app, member",
        )
        .bind(name)
        .bind(shown)
        .bind(format!("https://{}", self.domain))
        .bind(&RSA.1)
        .bind(discoverable)
        .bind(&token)
        .execute(&self.db)
        .await
        .unwrap();
        token
    }

    async fn api(&self, method: &str, path: &str, token: &str, body: Value) -> Value {
        let response = reqwest::Client::new()
            .request(
                method.parse().unwrap(),
                format!("http://127.0.0.1:{}{path}", self.port),
            )
            .header("host", self.domain)
            .header("x-forwarded-proto", "https")
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let body = response.text().await.unwrap();
        assert!(status.is_success(), "{path} answered {status}: {body}");
        serde_json::from_str(&body).unwrap()
    }
}

/// The whole loop: eunha registers itself with the provider its configuration
/// declares and turns its capabilities on; the provider subscribes, and asks
/// for what there is; eunha announces it; the provider fetches it from eunha;
/// and a search eunha signs finds it. Then what eunha's members change.
#[tokio::test]
#[ignore = "needs PostgreSQL, Redis and eunha; use ops/test.sh"]
async fn a_real_eunha_shares_searches_and_withdraws() {
    let domain = "garden.eunha.test";
    let (_, database_url) = control_plane(&[domain]).await;
    let mut eunha = Eunha::new(domain).await;
    let provider = Provider::start(
        Admission::EunhaSpace { database_url },
        HashMap::from([(domain.to_owned(), format!("127.0.0.1:{}", eunha.port))]),
        true,
    )
    .await;
    // There before the instance got the provider: the backfill has to find
    // the one, and not the other.
    let alice = eunha.member("alice", "은하 정원사", true).await;
    eunha.member("hidden", "은하 숨은이", false).await;
    eunha.declare(&provider.base);
    eunha.start().await;

    let indexed = async || {
        sqlx::query_as::<_, (String, String)>("SELECT uri, display_name FROM accounts ORDER BY uri")
            .fetch_all(provider.db())
            .await
            .unwrap()
    };
    let mut found = vec![];
    for _ in 0..600 {
        found = indexed().await;
        if !found.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(found.len(), 1, "not indexed; eunha said: {}", eunha.log());
    let (uri, name) = found.remove(0);
    assert!(uri.starts_with(&format!("https://{domain}/")), "{uri}");
    assert_eq!(name, "은하 정원사");
    assert_eq!(provider.count("server_capabilities").await, 5);
    assert_eq!(provider.count("subscriptions").await, 2);

    // Searching as eunha does, with its key, and checking the answer with
    // the provider's that eunha keeps.
    let (server_id, pem, provider_pem): (String, String, String) = sqlx::query_as(
        "SELECT remote_identifier, server_private_key_pem, provider_public_key_pem
           FROM fasp_providers WHERE confirmed",
    )
    .fetch_one(&eunha.db)
    .await
    .unwrap();
    let ojak::sig::integrity::PublicKey::Ed25519(key) =
        ojak::sig::integrity::PublicKey::from_spki_pem(&provider_pem).unwrap()
    else {
        panic!("not an Ed25519 key")
    };
    let server = Server {
        host: domain.into(),
        id: server_id,
        base: provider.base.clone(),
        seed: signing::parse_ed25519(&pem).unwrap().0,
        provider: *key,
    };
    assert_eq!(server.search("은하").await, [uri.clone()]);
    // And eunha's own search asks it, and is answered.
    let searches = || {
        let answered = provider.answered.lock().unwrap();
        answered
            .iter()
            .filter(|(path, status)| path == "/fasp/account_search/v0/search" && *status == 200)
            .count()
    };
    let before = searches();
    let path = "/api/v2/search?q=%EC%9D%80%ED%95%98%20%EC%A0%95%EC%9B%90&type=accounts";
    eunha.api("GET", path, &alice, Value::Null).await;
    eventually("eunha searches the provider", 30, || async {
        searches() > before
    })
    .await;

    // A post as it is made, and only the public one.
    for (visibility, text) in [("public", "안녕하세요"), ("unlisted", "조용히")] {
        let status = json!({"status": text, "visibility": visibility, "language": "ko"});
        eunha.api("POST", "/api/v1/statuses", &alice, status).await;
    }
    eventually("the post is indexed", 60, || async {
        provider.count("posts").await == 1
    })
    .await;
    assert_eq!(
        server.search_with("은하", &[("language", "ko")]).await,
        [uri.clone()]
    );
    assert!(
        server
            .search_with("은하", &[("language", "en")])
            .await
            .is_empty()
    );

    // What it says is found, by a search eunha makes for its member as well.
    let posts = server.posts("안녕", &[]).await;
    assert_eq!(posts.len(), 1);
    assert!(server.posts("조용히", &[]).await.is_empty());
    let path = "/api/v2/search?q=%EC%95%88%EB%85%95&type=statuses";
    eunha.api("GET", path, &alice, Value::Null).await;
    eventually("eunha searches the provider for posts", 30, || async {
        let answered = provider.answered.lock().unwrap();
        answered.contains(&("/fasp/post_search/v0/search".to_owned(), 200))
    })
    .await;

    // A reply and a boost, each read from eunha as its own document, and
    // what the provider then says of the post.
    let made = eunha
        .api(
            "GET",
            "/api/v1/timelines/public?local=true",
            &alice,
            Value::Null,
        )
        .await;
    let id = made[0]["id"].as_str().unwrap().to_owned();
    let reply = json!({"status": "대답", "visibility": "public", "in_reply_to_id": id});
    eunha.api("POST", "/api/v1/statuses", &alice, reply).await;
    let boost = format!("/api/v1/statuses/{id}/reblog");
    eunha.api("POST", &boost, &alice, json!({})).await;
    eventually("the reply and the boost are indexed", 60, || async {
        provider.count("posts").await == 2 && provider.count("reposts").await == 1
    })
    .await;
    let uri_of_post: String = url::form_urlencoded::byte_serialize(posts[0].as_bytes()).collect();
    for (kind, found) in [("replies", 1), ("reposts", 1)] {
        let path = format!("/post_responses/v0/{kind}?uri={uri_of_post}");
        let answer = server.call("GET", &path, Value::Null).await;
        assert_eq!(answer.body.as_array().unwrap().len(), found, "{kind}");
    }
    let unboost = format!("/api/v1/statuses/{id}/unreblog");
    eunha.api("POST", &unboost, &alice, json!({})).await;
    eventually("the boost is forgotten", 60, || async {
        provider.count("reposts").await == 0
    })
    .await;

    // A new name, and then no longer wanting to be found.
    let edit = async |change: Value| {
        eunha
            .api(
                "PATCH",
                "/api/v1/accounts/update_credentials",
                &alice,
                change,
            )
            .await;
    };
    edit(json!({"display_name": "Gardener"})).await;
    eventually("the new name is found", 60, || async {
        server.search("gardener").await == [uri.clone()]
    })
    .await;
    edit(json!({"discoverable": false})).await;
    eventually("the account is forgotten", 60, || async {
        indexed().await.is_empty() && provider.count("posts").await == 0
    })
    .await;
    // Unlisted posts, the hidden account and what was withdrawn: nothing.
    assert!(server.search("은하").await.is_empty());
}
