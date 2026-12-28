//! The provider against a fediverse made up for it. Run with `ops/test.sh`,
//! which starts the PostgreSQL it needs. `README.md` maps the specification's
//! requirements to these.

// `[uri.clone()]` reads as what it is, a list of one.
#![allow(clippy::cloned_ref_to_slice_refs)]

mod common;

use common::*;
use eunha_discovery::config::Admission;
use eunha_discovery::{queue, servers, signing, statistics};
use serde_json::{Value, json};

const HOSTS: [&str; 6] = [
    "one.example",
    "two.example",
    "far.example",
    "evil.example",
    "web.example",
    "handle.example",
];

async fn start(workers: bool) -> (World, Provider) {
    let world = World::new().await;
    let allowed = Admission::Allowlist {
        domains: vec!["one.example".into(), "two.example".into()],
    };
    let provider = Provider::start(allowed, world.routes(&HOSTS), workers).await;
    world.inner.lock().unwrap().provider_pem = provider.app.actor_public_key_pem.clone();
    (world, provider)
}

/// A server with everything on.
async fn member(provider: &Provider, world: &World, host: &str) -> Server {
    let server = register(provider, world, host).await;
    for capability in [
        "account_search",
        "follow_recommendation",
        "data_sharing",
        "post_search",
        "post_responses",
    ] {
        server.activate(capability).await;
    }
    server
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn registers_only_the_servers_it_admits() {
    let (world, provider) = start(false).await;
    let pem = || signing::generate_ed25519().unwrap();
    let key = |host: &str| format!("https://{host}/actor#main-key");
    let now = signing::now();

    // Not admitted, and not even asked for its actor.
    instance_actor(&world, "evil.example");
    let answer =
        post_registration(&provider, "evil.example", &key("evil.example"), &pem(), now).await;
    assert_eq!(answer.status, 403);
    assert_eq!(world.hits("https://evil.example/actor"), 0);
    // Someone else's key for an admitted server's base URL.
    let answer =
        post_registration(&provider, "one.example", &key("evil.example"), &pem(), now).await;
    assert_eq!(answer.status, 403);
    // A member's key, not the instance's.
    world.put(json!({
        "id": "https://one.example/users/mallory", "type": "Person",
        "publicKey": {
            "id": "https://one.example/users/mallory#main-key",
            "owner": "https://one.example/users/mallory", "publicKeyPem": RSA.1,
        },
    }));
    let mallory = "https://one.example/users/mallory#main-key";
    let answer = post_registration(&provider, "one.example", mallory, &pem(), now).await;
    assert_eq!(answer.status, 401);
    instance_actor(&world, "one.example");
    // Signed too long ago.
    let old = post_registration(
        &provider,
        "one.example",
        &key("one.example"),
        &pem(),
        now - 301,
    )
    .await;
    assert_eq!(old.status, 401);
    // Its actor cannot be read for now: to be tried again.
    world.answer("https://one.example/actor", 500);
    let answer =
        post_registration(&provider, "one.example", &key("one.example"), &pem(), now).await;
    assert_eq!(answer.status, 503);
    assert_eq!(provider.count("servers").await, 0);

    instance_actor(&world, "one.example");
    let once = pem();
    let answer = post_registration(&provider, "one.example", &key("one.example"), &once, now).await;
    assert_eq!(answer.status, 201);
    assert_eq!(answer.body.as_object().unwrap().len(), 2);
    // The same request again changes nothing.
    let again = post_registration(&provider, "one.example", &key("one.example"), &once, now).await;
    assert_eq!(again.status, 401);
    // Registering anew takes the old registration's place.
    let anew = post_registration(&provider, "one.example", &key("one.example"), &pem(), now).await;
    assert_eq!(anew.status, 201);
    assert_ne!(anew.body["serverId"], answer.body["serverId"]);
    assert_eq!(provider.count("servers").await, 1);
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn answers_only_requests_signed_by_a_registered_server() {
    let (world, provider) = start(false).await;
    let one = register(&provider, &world, "one.example").await;
    let now = signing::now();
    let get = |id: String, created| {
        let one = &one;
        async move {
            one.call_as(&id, "GET", "/provider_info", String::new(), created)
                .await
                .1
                .status
        }
    };
    assert_eq!(get(one.id.clone(), now).await, 200);
    assert_eq!(get(uuid::Uuid::new_v4().to_string(), now).await, 401);
    assert_eq!(get("nobody".into(), now).await, 401);
    assert_eq!(get(one.id.clone(), now - 301).await, 401);
    assert_eq!(get(one.id.clone(), now + 120).await, 401);
    let unsigned = send(
        "GET",
        &format!("{}/provider_info", provider.base),
        vec![],
        String::new(),
    )
    .await;
    assert_eq!(unsigned.1.status, 401);

    // A body other than the one signed for, whether or not its digest is.
    let url = format!("{}/data_sharing/v0/announcements", provider.base);
    let signed = ojak::sig::rfc9421::sign_request(
        "POST",
        &url,
        Some(b"{}"),
        &one.id,
        &ojak::sig::rfc9421::SigningKey::Ed25519(&one.seed),
        now,
    )
    .unwrap();
    for digest in [
        signed.content_digest.clone().unwrap(),
        ojak::sig::rfc9421::content_digest(b"[]"),
    ] {
        let headers = vec![
            ("content-digest", digest),
            ("signature-input", signed.signature_input.clone()),
            ("signature", signed.signature.clone()),
        ];
        assert_eq!(send("POST", &url, headers, "[]".into()).await.1.status, 401);
    }

    // `call` checks that each answer is signed.
    let info = one.call("GET", "/provider_info", Value::Null).await;
    assert_eq!(info.status, 200);
    assert_eq!(
        info.body,
        json!({
            "name": "Test discovery",
            "privacyPolicy": [{"url": "https://example.com/privacy", "language": "en"}],
            "capabilities": [
                {"id": "account_search", "version": "0.1"},
                {"id": "follow_recommendation", "version": "0.1"},
                {"id": "data_sharing", "version": "0.1"},
                {"id": "post_search", "version": "0.1"},
                {"id": "post_responses", "version": "0.1"},
            ],
            "contactEmail": "discovery@example.com",
        })
    );
    for (method, path, status) in [
        ("POST", "/capabilities/account_search/0/activation", 204),
        ("POST", "/capabilities/account_search/0.1/activation", 204),
        ("DELETE", "/capabilities/account_search/0/activation", 204),
        ("POST", "/capabilities/trends/0/activation", 404),
        ("POST", "/capabilities/account_search/9/activation", 404),
        ("GET", "/account_search/v0/search?term=x", 403),
    ] {
        assert_eq!(
            one.call(method, path, Value::Null).await.status,
            status,
            "{path}"
        );
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn asks_a_server_for_data_only_while_it_shares_data() {
    let (world, provider) = start(false).await;
    let one = register(&provider, &world, "one.example").await;
    one.activate("account_search").await;
    assert!(!servers::share(&provider.app).await.unwrap());
    assert!(world.calls().is_empty());

    one.activate("data_sharing").await;
    let share = || async {
        eventually("sharing is due", 5, || async {
            servers::share(&provider.app).await.unwrap()
        })
        .await;
    };
    share().await;
    let calls = world.calls();
    let asked: Vec<(&str, &Value)> = calls
        .iter()
        .map(|c| (c.path.rsplit('/').next().unwrap(), &c.body))
        .collect();
    let subscription = |category: &str| json!({"category": category, "subscriptionType": "lifecycle", "maxBatchSize": 100});
    let backfill = |category: &str| json!({"category": category, "maxCount": 100});
    assert_eq!(
        asked,
        [
            ("event_subscriptions", &subscription("account")),
            ("event_subscriptions", &subscription("content")),
            ("backfill_requests", &backfill("account")),
            ("backfill_requests", &backfill("content")),
        ]
    );
    assert!(!servers::share(&provider.app).await.unwrap());

    // Asked for the rest only once told there is more.
    let batch = |more: bool| {
        json!({
            "source": {"backfillRequest": {"id": "7"}}, "category": "account",
            "objectUris": ["https://far.example/users/a"], "moreObjectsAvailable": more,
        })
    };
    for (more, continuations) in [(true, 1), (false, 1)] {
        let path = "/data_sharing/v0/announcements";
        assert_eq!(one.call("POST", path, batch(more)).await.status, 204);
        servers::share(&provider.app).await.unwrap();
        let asked = world
            .calls()
            .iter()
            .filter(|c| c.path == "/api/fasp/data_sharing/v0/backfill_requests/7/continuation")
            .inspect(|c| assert_eq!(c.body, Value::Null))
            .count();
        assert_eq!(asked, continuations);
    }

    // Off: nothing more is asked, and what is announced is not taken.
    let off = "/capabilities/data_sharing/0/activation";
    assert_eq!(one.call("DELETE", off, Value::Null).await.status, 204);
    let before = (world.calls().len(), provider.count("fetch_queue").await);
    one.announce("account", "new", &["https://far.example/users/b"])
        .await;
    one.call("POST", "/data_sharing/v0/announcements", batch(true))
        .await;
    assert!(!servers::share(&provider.app).await.unwrap());
    let after = (world.calls().len(), provider.count("fetch_queue").await);
    assert_eq!(before, after);
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn indexes_only_what_opted_in_and_only_once() {
    let (world, provider) = start(false).await;
    let one = member(&provider, &world, "one.example").await;
    let two = member(&provider, &world, "two.example").await;
    let far = |name: &str, more: Value| world.actor("far.example", name, more);
    let open = far("open", json!({"name": "Open Alice"}));
    let quiet = far("quiet", json!({"name": "Quiet Alice", "indexable": false}));
    let closed = far(
        "closed",
        json!({"name": "Closed Alice", "discoverable": false}),
    );
    let silent = far("silent", json!({"name": "Silent Alice"}));
    {
        let mut inner = world.inner.lock().unwrap();
        let actor = &mut inner.documents.get_mut(&silent).unwrap().1;
        actor.as_object_mut().unwrap().remove("discoverable");
    }
    // Says it is another server's.
    let liar = "https://evil.example/users/open";
    let mut lie = world.inner.lock().unwrap().documents[&open].1.clone();
    lie["name"] = json!("Lying Alice");
    world
        .inner
        .lock()
        .unwrap()
        .documents
        .insert(liar.into(), (200, lie));
    let accounts = [&open, &quiet, &closed, &silent, liar];
    for server in [&one, &two] {
        server.announce("account", "new", &accounts).await;
    }
    assert_eq!(provider.count("fetch_queue").await, 5);
    provider.drain().await;
    two.announce("account", "new", &accounts[..1]).await;
    provider.drain().await;
    assert_eq!(world.hits(&open), 1);
    let mut found = one.search("alice").await;
    found.sort();
    assert_eq!(found, [open.clone(), quiet.clone()]);
    assert_eq!(provider.count("accounts").await, 2);

    let posts = [
        world.note(&open, "1", "ko", json!({})),
        world.note(
            &open,
            "2",
            "en",
            json!({"to": [format!("{open}/followers")], "cc": ["as:Public"]}),
        ),
        world.note(&quiet, "3", "en", json!({})),
        world.note(&closed, "4", "en", json!({})),
        world.note(
            &open,
            "5",
            "en",
            json!({"published": "2020-01-01T00:00:00Z"}),
        ),
    ];
    let uris: Vec<&str> = posts.iter().map(String::as_str).collect();
    one.announce("content", "new", &uris).await;
    // The one by an author not indexed waits for a look at the author.
    eventually("the posts are looked at", 40, || async {
        provider.drain().await;
        provider.count("fetch_queue").await == 0
    })
    .await;
    let kept: Vec<String> = sqlx::query_scalar("SELECT uri FROM posts")
        .fetch_all(provider.db())
        .await
        .unwrap();
    assert_eq!(kept, posts[..1]);
    assert_eq!(provider.count("accounts").await, 2);

    // An author who no longer allows indexing takes their posts along.
    far("open", json!({"name": "Open Alice", "indexable": false}));
    sqlx::query("UPDATE accounts SET checked_at = now() - interval '1 hour'")
        .execute(provider.db())
        .await
        .unwrap();
    one.announce("account", "update", &[&open]).await;
    provider.drain().await;
    assert_eq!(provider.count("posts").await, 0);
    assert_eq!(one.search("open").await, [open]);
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn forgets_at_once_what_is_withdrawn_or_deleted() {
    let (world, provider) = start(false).await;
    let one = member(&provider, &world, "one.example").await;
    let local = world.actor("one.example", "alice", json!({}));
    let remote = world.actor("far.example", "alice", json!({}));
    let index = async || {
        one.announce("account", "new", &[&local, &remote]).await;
        provider.drain().await;
        assert_eq!(one.search("alice").await.len(), 2);
    };
    index().await;

    // Deleted: gone before anything is fetched. The origin is asked later
    // about an account that is not the announcing server's.
    one.announce("account", "delete", &[&local, &remote]).await;
    assert!(one.search("alice").await.is_empty());
    let queued: Vec<String> = sqlx::query_scalar("SELECT uri FROM fetch_queue")
        .fetch_all(provider.db())
        .await
        .unwrap();
    assert_eq!(queued, [remote.clone()]);
    provider.drain().await;
    assert!(one.search("alice").await.is_empty());
    sqlx::query("DELETE FROM fetch_queue")
        .execute(provider.db())
        .await
        .unwrap();
    index().await;

    // Withdrawn: the update is fetched ahead of all else.
    world.actor("far.example", "alice", json!({"discoverable": false}));
    one.announce("account", "update", &[&remote]).await;
    let (priority, soon): (i16, bool) =
        sqlx::query_as("SELECT priority, due_at <= now() + interval '10 seconds' FROM fetch_queue")
            .fetch_one(provider.db())
            .await
            .unwrap();
    assert_eq!((priority, soon), (0, true));
    sqlx::query("UPDATE fetch_queue SET due_at = now()")
        .execute(provider.db())
        .await
        .unwrap();
    provider.drain().await;
    assert_eq!(one.search("alice").await, [local.clone()]);

    // Deleted while being fetched: what was fetched is not kept.
    world.actor("far.example", "alice", json!({}));
    one.announce("account", "new", &[&remote]).await;
    world.inner.lock().unwrap().delay = std::time::Duration::from_millis(500);
    let app = provider.app.clone();
    let fetching = tokio::spawn(async move { queue::work(&app).await.unwrap() });
    eventually("it is being fetched", 5, || async {
        sqlx::query_scalar("SELECT attempts > 0 FROM fetch_queue")
            .fetch_one(provider.db())
            .await
            .unwrap()
    })
    .await;
    one.announce("account", "delete", &[&remote]).await;
    assert!(fetching.await.unwrap());
    world.inner.lock().unwrap().delay = std::time::Duration::ZERO;
    assert_eq!(one.search("alice").await, [local.clone()]);

    // Nothing to be read any more, however the origin puts it.
    for status in [404, 410, 401, 403] {
        world.actor("one.example", "alice", json!({}));
        one.announce("account", "new", &[&local]).await;
        provider.drain().await;
        assert_eq!(provider.count("accounts").await, 1);
        world.answer(&local, status);
        one.announce("account", "update", &[&local]).await;
        sqlx::query("UPDATE fetch_queue SET due_at = now()")
            .execute(provider.db())
            .await
            .unwrap();
        provider.drain().await;
        assert_eq!(provider.count("accounts").await, 0, "{status}");
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn looks_again_within_a_week() {
    let (world, provider) = start(false).await;
    let one = member(&provider, &world, "one.example").await;
    let kept = world.actor("far.example", "kept", json!({"name": "Alice"}));
    let left = world.actor("far.example", "left", json!({"name": "Alice"}));
    let post = world.note(&kept, "1", "en", json!({}));
    let old = world.note(&kept, "2", "en", json!({}));
    one.announce("account", "new", &[&kept, &left]).await;
    provider.drain().await;
    one.announce("content", "new", &[&post, &old]).await;
    provider.drain().await;
    assert_eq!(provider.count("posts").await, 2);

    queue::maintain(provider.db()).await.unwrap();
    assert_eq!(provider.count("fetch_queue").await, 0);
    sqlx::raw_sql(
        "UPDATE accounts SET checked_at = now() - interval '6 days 1 minute';
         UPDATE posts SET checked_at = now() - interval '6 days 1 minute'",
    )
    .execute(provider.db())
    .await
    .unwrap();
    sqlx::query("UPDATE posts SET published_at = now() - interval '366 days' WHERE uri = $1")
        .bind(&old)
        .execute(provider.db())
        .await
        .unwrap();
    world.actor("far.example", "kept", json!({"name": "Alicia"}));
    world.actor(
        "far.example",
        "left",
        json!({"name": "Alice", "discoverable": false}),
    );
    queue::maintain(provider.db()).await.unwrap();
    assert_eq!(provider.count("posts").await, 1, "past its time");
    assert_eq!(provider.count("fetch_queue").await, 3);
    provider.drain().await;
    assert_eq!(one.search("alicia").await, [kept.clone()]);
    assert_eq!(provider.count("accounts").await, 1);
    assert_eq!(world.hits(&post), 2);

    // Its host gone, it is not shown past the week, and forgotten in the end.
    world.answer(&kept, 503);
    sqlx::query("UPDATE accounts SET checked_at = now() - interval '7 days'")
        .execute(provider.db())
        .await
        .unwrap();
    assert!(one.search("alicia").await.is_empty());
    queue::maintain(provider.db()).await.unwrap();
    for attempt in 1..=8 {
        assert_eq!(provider.count("accounts").await, 1, "attempt {attempt}");
        assert!(queue::work(&provider.app).await.unwrap());
        // Backing off, from the host and the object alike.
        assert!(!queue::work(&provider.app).await.unwrap());
        sqlx::raw_sql("UPDATE hosts SET not_before = now(); UPDATE fetch_queue SET due_at = now()")
            .execute(provider.db())
            .await
            .unwrap();
    }
    assert_eq!(provider.count("accounts").await, 0);
    assert_eq!(provider.count("fetch_queue").await, 0);
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn knocks_twice_and_remembers_which_door_opened() {
    let (world, provider) = start(false).await;
    let one = member(&provider, &world, "one.example").await;
    world
        .inner
        .lock()
        .unwrap()
        .cavage_only
        .insert("far.example".into());
    let fetch = async |name: &str| {
        let uri = world.actor("far.example", name, json!({}));
        one.announce("account", "new", &[&uri]).await;
        provider.drain().await;
        assert_eq!(one.search(name).await, [uri.clone()]);
        world.hits(&uri)
    };
    assert_eq!(fetch("first").await, 2);
    assert_eq!(fetch("second").await, 1);
    // RFC 9421 is tried again once a week has passed.
    sqlx::query("UPDATE hosts SET scheme_seen_at = now() - interval '8 days'")
        .execute(provider.db())
        .await
        .unwrap();
    assert_eq!(fetch("third").await, 2);

    // Its actor, by which others check those signatures.
    let base = &provider.base;
    let actor = send("GET", &format!("{base}/actor"), vec![], String::new())
        .await
        .1;
    assert_eq!(actor.body["type"], "Application");
    assert_eq!(actor.body["id"], format!("{base}/actor"));
    assert_eq!(
        actor.body["publicKey"]["id"],
        format!("{base}/actor#main-key")
    );
    let outbox = actor.body["outbox"].as_str().unwrap();
    let outbox = send("GET", outbox, vec![], String::new()).await.1;
    assert_eq!(outbox.body["totalItems"], 0);
    let inbox = actor.body["inbox"].as_str().unwrap();
    assert_eq!(send("POST", inbox, vec![], "{}".into()).await.1.status, 202);
    let origin = base.trim_end_matches("/fasp");
    let host = origin.trim_start_matches("http://");
    let finger = format!("{origin}/.well-known/webfinger?resource=acct:discovery@{host}");
    let finger = send("GET", &finger, vec![], String::new()).await.1;
    assert_eq!(finger.body["links"][0]["href"], actor.body["id"]);
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn searches_by_relevance_in_any_script() {
    let (world, provider) = start(false).await;
    let one = member(&provider, &world, "one.example").await;
    let far = |name: &str, shown: &str| world.actor("far.example", name, json!({"name": shown}));
    let exact = far("eunha", "Someone");
    let name = far("milkyway", "은하수 여행자");
    let inside = far("traveller", "우리은하 천문대");
    let decomposed = far("nfd", "김지혁");
    let teapot = far("teapot", "Tea Pot 100%");
    let accounts = [&exact, &name, &inside, &decomposed, &teapot];
    one.announce("account", "new", &accounts.map(String::as_str))
        .await;
    provider.drain().await;

    assert_eq!(one.search("은하").await, [name.clone(), inside.clone()]);
    assert_eq!(one.search("은").await.len(), 2);
    assert_eq!(one.search("천문대").await, [inside.clone()]);
    assert_eq!(one.search("김지혁").await, [decomposed.clone()]);
    assert_eq!(one.search("EUNHA").await, [exact.clone()]);
    // A letter off, still found.
    assert_eq!(one.search("teapott").await, [teapot.clone()]);
    assert_eq!(one.search("@eunha@far.example").await, [exact.clone()]);
    assert_eq!(one.search("100%").await, [teapot.clone()]);
    // Neither a pattern nor everybody at the host.
    assert!(one.search("%").await == [teapot.clone()]);
    assert!(one.search("_").await.is_empty());
    assert!(one.search("far.example").await.is_empty());

    // Only accounts posting in the language, by basic filtering.
    let post = world.note(&name, "1", "ko-KR", json!({}));
    one.announce("content", "new", &[&post]).await;
    provider.drain().await;
    let language = async |l: &str| one.search_with("은하", &[("language", l)]).await;
    assert_eq!(language("ko").await, [name.clone()]);
    assert_eq!(language("KO-kr").await, [name.clone()]);
    assert_eq!(language("*").await.len(), 2);
    assert!(language("k").await.is_empty());
    assert!(language("en").await.is_empty());

    // A page at a time, with the next one linked.
    let path = "/account_search/v0/search?term=%EC%9D%80%ED%95%98&limit=1";
    let first = one.call("GET", path, Value::Null).await;
    assert_eq!(first.body, json!([name]));
    let link = first.headers["link"].to_str().unwrap();
    let next = link
        .strip_prefix(&format!("<{}", provider.base))
        .and_then(|l| l.strip_suffix(">; rel=\"next\""))
        .unwrap();
    let second = one.call("GET", next, Value::Null).await;
    assert_eq!(second.body, json!([inside]));
    assert!(!second.headers.contains_key("link"));

    for (path, status) in [
        ("/account_search/v0/search", 422),
        ("/account_search/v0/search?term=", 422),
        ("/account_search/v0/search?term=a&limit=0", 422),
        ("/follow_recommendation/v0/accounts", 422),
        (
            "/follow_recommendation/v0/accounts?accountUri=https%3A%2F%2Fa%2Fb",
            200,
        ),
    ] {
        assert_eq!(
            one.call("GET", path, Value::Null).await.status,
            status,
            "{path}"
        );
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn finds_posts_by_what_they_say_while_their_author_lets_them() {
    let (world, provider) = start(false).await;
    let one = member(&provider, &world, "one.example").await;
    let far = world.actor("far.example", "a", json!({}));
    let quiet = world.actor("far.example", "quiet", json!({"indexable": false}));
    let note = |author: &str, id: &str, language: &str, day: u32, html: &str| {
        let published = time::OffsetDateTime::now_utc() - time::Duration::days(day.into());
        world.note(
            author,
            id,
            language,
            json!({
                "content": html,
                "contentMap": { language: html },
                "published": published
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap(),
            }),
        )
    };
    let old = note(&far, "1", "ko", 300, "<p>은하수를 <b>보러</b> 갔다</p>");
    let new = note(
        &far,
        "2",
        "ko-KR",
        2,
        "<p>오늘의 은하<br>100% MILKY way</p>",
    );
    let gone = note(&far, "3", "ko", 366, "<p>은하</p>");
    let unasked = note(&quiet, "4", "ko", 1, "<p>은하</p>");
    let search = async |term: &str| one.posts(term, &[]).await;
    one.announce("content", "new", &[&old, &new, &gone, &unasked])
        .await;
    eventually("the posts are fetched", 20, || async {
        provider.drain().await;
        sqlx::raw_sql("UPDATE fetch_queue SET due_at = now()")
            .execute(provider.db())
            .await
            .unwrap();
        provider.count("fetch_queue").await == 0
    })
    .await;

    assert_eq!(search("은하").await, [new.clone(), old.clone()]);
    assert_eq!(search("은하수를  보러").await, [old.clone()]);
    assert_eq!(search("Milky Way").await, [new.clone()]);
    assert_eq!(search("０% milky").await, [new.clone()]);
    assert_eq!(search("%").await, [new.clone()]);
    assert!(search("_").await.is_empty());
    assert!(search("<b>").await.is_empty());
    assert!(search("은하 way").await.is_empty());
    assert_eq!(
        one.posts("은하", &[("language", "ko-kr")]).await,
        [new.clone()]
    );

    let path = "/post_search/v0/search?term=%EC%9D%80%ED%95%98&limit=1";
    let first = one.call("GET", path, Value::Null).await;
    assert_eq!(first.body, json!([new]));
    assert!(
        first.headers["link"]
            .to_str()
            .unwrap()
            .contains("/post_search/v0/search?")
    );

    // Edited, and then no longer to be searched, though the author still is.
    note(&far, "2", "ko", 2, "<p>별</p>");
    one.announce("content", "update", &[&new]).await;
    sqlx::raw_sql("UPDATE fetch_queue SET due_at = now()")
        .execute(provider.db())
        .await
        .unwrap();
    provider.drain().await;
    assert_eq!(search("은하").await, [old.clone()]);
    assert_eq!(search("별").await, [new.clone()]);
    one.announce("content", "delete", &[&new]).await;
    assert!(search("별").await.is_empty());
    sqlx::raw_sql("UPDATE posts SET checked_at = now() - interval '7 days'")
        .execute(provider.db())
        .await
        .unwrap();
    assert!(search("은하").await.is_empty(), "nobody confirmed it");

    let off = "/capabilities/post_search/0/activation";
    assert_eq!(one.call("DELETE", off, Value::Null).await.status, 204);
    assert_eq!(one.call("GET", path, Value::Null).await.status, 403);
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn says_what_answers_a_post_while_its_author_lets_it() {
    let (world, provider) = start(false).await;
    let one = member(&provider, &world, "one.example").await;
    let far = world.actor("far.example", "alice", json!({}));
    let web = world.actor("web.example", "bob", json!({}));
    let quiet = world.actor("far.example", "quiet", json!({"indexable": false}));
    // Not indexed itself: its author never asked to be.
    let post = "https://evil.example/notes/1";
    let at = |minute: u32| format!("2026-12-01T00:{minute:02}:00Z");
    let reply = |author: &str, id: &str, to: &str, minute: u32, more: Value| {
        let mut note = json!({"inReplyTo": to, "published": at(minute)});
        note.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        world.note(author, id, "ko", note)
    };
    let repost = |author: &str, id: &str, to: Value, minute: u32| {
        world.put(json!({
            "id": format!("{author}/statuses/{id}/activity"), "type": "Announce",
            "actor": author, "to": to, "published": at(minute), "object": post,
        }))
    };
    let public = json!(["https://www.w3.org/ns/activitystreams#Public"]);
    let followers = json!([format!("{far}/followers")]);

    let first = reply(&far, "1", post, 1, json!({}));
    let below = reply(&web, "2", &first, 3, json!({}));
    let second = reply(&web, "3", post, 2, json!({}));
    let hidden = reply(&quiet, "4", post, 1, json!({}));
    let private = reply(&far, "5", post, 1, json!({"to": followers}));
    let elsewhere = reply(&far, "6", "https://evil.example/notes/2", 1, json!({}));
    let old = repost(&far, "7", public.clone(), 1);
    let new = repost(&web, "8", public.clone(), 2);
    let quietly = repost(&quiet, "9", public.clone(), 3);
    let privately = repost(&far, "10", followers.clone(), 3);
    let index = async |uris: &[&String]| {
        let uris: Vec<&str> = uris.iter().map(|uri| uri.as_str()).collect();
        one.announce("content", "new", &uris).await;
        eventually("they are looked at", 40, || async {
            sqlx::raw_sql("UPDATE fetch_queue SET due_at = now()")
                .execute(provider.db())
                .await
                .unwrap();
            provider.drain().await;
            provider.count("fetch_queue").await == 0
        })
        .await;
    };
    index(&[
        &first, &below, &second, &hidden, &private, &elsewhere, &old, &new, &quietly, &privately,
    ])
    .await;

    let path = |kind: &str, more: &str| {
        let uri: String = url::form_urlencoded::byte_serialize(post.as_bytes()).collect();
        format!("/post_responses/v0/{kind}?uri={uri}{more}")
    };
    let ask = async |kind: &str| {
        let answer = one.call("GET", &path(kind, ""), Value::Null).await;
        assert_eq!(answer.status, 200);
        serde_json::from_value::<Vec<String>>(answer.body).unwrap()
    };
    assert_eq!(
        ask("replies").await,
        [first.clone(), second.clone(), below.clone()]
    );
    assert_eq!(ask("reposts").await, [new.clone(), old.clone()]);
    // Known already: not fetched again for being announced again.
    let fetched = world.hits(&old);
    index(&[&old]).await;
    assert_eq!(world.hits(&old), fetched);

    let page = one
        .call("GET", &path("replies", "&limit=1&offset=1"), Value::Null)
        .await;
    assert_eq!(page.body, json!([second]));
    let next = page.headers["link"].to_str().unwrap();
    assert!(next.contains("/post_responses/v0/replies?uri=https"));
    assert!(next.contains("offset=2"), "{next}");
    let last = one
        .call("GET", &path("replies", "&limit=1&offset=2"), Value::Null)
        .await;
    assert_eq!(last.body, json!([below]));
    assert!(!last.headers.contains_key("link"));
    for bad in ["", "?uri=", "?uri=x&limit=0", "?uri=x&offset=-1"] {
        let path = format!("/post_responses/v0/replies{bad}");
        assert_eq!(one.call("GET", &path, Value::Null).await.status, 422);
    }

    // Undone, and deleted, with what hangs below it.
    one.announce("content", "delete", &[&new, &first]).await;
    assert_eq!(ask("reposts").await, [old.clone()]);
    assert_eq!(ask("replies").await, [second.clone()]);
    // Two posts that say they answer each other are no endless thread.
    reply(&web, "3", &below, 2, json!({}));
    reply(&web, "2", &second, 3, json!({}));
    sqlx::raw_sql("UPDATE posts SET checked_at = now() - interval '1 hour'")
        .execute(provider.db())
        .await
        .unwrap();
    one.announce("content", "update", &[&second, &below]).await;
    provider.drain().await;
    assert!(ask("replies").await.is_empty());
    let circle: String = url::form_urlencoded::byte_serialize(second.as_bytes()).collect();
    let answer = one
        .call(
            "GET",
            &format!("/post_responses/v0/replies?uri={circle}"),
            Value::Null,
        )
        .await;
    assert_eq!(answer.body, json!([below]));

    // Looked at again within a week, and not shown when nobody could.
    sqlx::raw_sql("UPDATE reposts SET checked_at = now() - interval '7 days'")
        .execute(provider.db())
        .await
        .unwrap();
    assert!(ask("reposts").await.is_empty(), "nobody confirmed it");
    queue::maintain(provider.db()).await.unwrap();
    provider.drain().await;
    assert_eq!(world.hits(&old), fetched + 1);
    assert_eq!(ask("reposts").await, [old.clone()]);

    // The author no longer lets their posts be searched.
    world.actor("far.example", "alice", json!({"indexable": false}));
    sqlx::raw_sql("UPDATE accounts SET checked_at = now() - interval '1 hour'")
        .execute(provider.db())
        .await
        .unwrap();
    one.announce("account", "update", &[&far]).await;
    provider.drain().await;
    assert_eq!(provider.count("reposts").await, 0);

    let off = "/capabilities/post_responses/0/activation";
    assert_eq!(one.call("DELETE", off, Value::Null).await.status, 204);
    let refused = one.call("GET", &path("replies", ""), Value::Null).await;
    assert_eq!(refused.status, 403);
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn finds_accounts_by_a_handle_at_another_domain() {
    let (world, provider) = start(false).await;
    let one = member(&provider, &world, "one.example").await;
    let answer = |actor: &str, subject: &str| {
        json!({
            "subject": format!("acct:{subject}"),
            "links": [{"rel": "self", "type": "application/activity+json", "href": actor}],
        })
    };
    // Its handle domain sends whoever asks on to where the server is.
    let uri = world.actor("web.example", "eunha", json!({}));
    let finger = "https://web.example/.well-known/webfinger?resource=acct%3Aeunha%40";
    let document = answer(&uri, "eunha@handle.example");
    for domain in ["web.example", "handle.example"] {
        world.finger("web.example", "eunha", domain, 200, document.clone());
    }
    let redirect = json!(format!("{finger}handle.example"));
    world.finger("handle.example", "eunha", "handle.example", 301, redirect);
    // The host is asked once for all of its accounts.
    let second = world.actor("web.example", "second", json!({}));
    // A domain that does not vouch for the account is not its handle's.
    let evil = world.actor("evil.example", "mallory", json!({}));
    let claim = answer(&evil, "mallory@handle.example");
    world.finger("evil.example", "mallory", "evil.example", 200, claim);

    one.announce("account", "new", &[&uri]).await;
    provider.drain().await;
    one.announce("account", "new", &[&second, &evil]).await;
    provider.drain().await;

    assert_eq!(one.search("@eunha@handle.example").await, [uri.clone()]);
    assert_eq!(one.search("second@handle.example").await, [second.clone()]);
    assert_eq!(one.search("mallory@evil.example").await, [evil.clone()]);
    assert!(one.search("mallory@handle.example").await.is_empty());
    assert_eq!(world.hits(&format!("{finger}web.example")), 1);
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn slows_down_a_server_that_searches_too_often() {
    let (world, provider) = start(false).await;
    let one = member(&provider, &world, "one.example").await;
    let two = member(&provider, &world, "two.example").await;
    let path = "/account_search/v0/search?term=a";
    let mut refused = None;
    for _ in 0..500 {
        let answer = one.call("GET", path, Value::Null).await;
        if answer.status != 200 {
            refused = Some(answer);
            break;
        }
    }
    let refused = refused.expect("never refused");
    assert_eq!(refused.status, 429);
    let wait: u64 = refused.headers["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(wait >= 1);
    // Nobody else waits, and a deletion always gets through.
    assert_eq!(two.call("GET", path, Value::Null).await.status, 200);
    one.announce("account", "delete", &["https://far.example/users/x"])
        .await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn shows_people_a_page_at_the_base_url() {
    let (_, provider) = start(false).await;
    let (body, answer) = send("GET", &provider.base, vec![], Default::default()).await;
    assert_eq!(answer.status, 200);
    assert_eq!(answer.headers["content-type"], "text/html; charset=utf-8");
    let policy = answer.headers["content-security-policy"].to_str().unwrap();
    assert!(policy.starts_with("default-src 'none'"));
    assert_eq!(&body[..], "<!doctype html><title>은하</title>".as_bytes());
}

#[tokio::test]
#[ignore = "needs PostgreSQL; use ops/test.sh"]
async fn counts_what_a_search_can_find() {
    let (world, provider) = start(false).await;
    let one = member(&provider, &world, "one.example").await;
    register(&provider, &world, "two.example").await;
    let listed = json!({ "discoverable": true });
    let uris = [
        world.actor("far.example", "a", listed.clone()),
        world.actor("far.example", "b", listed.clone()),
        world.actor("web.example", "c", listed),
        world.actor("web.example", "hidden", json!({ "discoverable": false })),
    ];
    let uris: Vec<&str> = uris.iter().map(String::as_str).collect();
    one.announce("account", "new", &uris).await;
    provider.drain().await;
    // Not confirmed for a week, so not found by a search either.
    sqlx::query("UPDATE accounts SET checked_at = now() - interval '8 days' WHERE uri = $1")
        .bind(uris[1])
        .execute(provider.db())
        .await
        .unwrap();

    // One post by an account that is found, and one by the account that is not.
    for uri in &uris[..2] {
        sqlx::query(
            "INSERT INTO posts (uri, account_id, published_at)
             SELECT uri || '/1', id, now() FROM accounts WHERE uri = $1",
        )
        .bind(uri)
        .execute(provider.db())
        .await
        .unwrap();
    }

    // And one in the last second of yesterday in Seoul.
    sqlx::query(
        "INSERT INTO posts (uri, account_id, published_at)
         SELECT uri || '/2', id,
                date_trunc('day', now(), 'Asia/Seoul') - interval '1 second'
           FROM accounts WHERE uri = $1",
    )
    .bind(uris[0])
    .execute(provider.db())
    .await
    .unwrap();

    // Recorded once in five minutes, whoever calls.
    statistics::record(provider.db()).await.unwrap();
    statistics::record(provider.db()).await.unwrap();
    assert_eq!(provider.count("totals").await, 1);
    // A month of counts, which are thinned out, and one from too long ago.
    sqlx::query(
        "INSERT INTO totals SELECT now() - n * interval '5 minutes', 1, 1
           FROM generate_series(1, 8000) n
         UNION ALL SELECT now() - interval '2 years', 9, 9",
    )
    .execute(provider.db())
    .await
    .unwrap();
    statistics::record(provider.db()).await.unwrap();
    assert_eq!(provider.count("totals").await, 8001);

    let url = format!("{}/statistics", provider.base);
    let (_, answer) = send("GET", &url, vec![], Default::default()).await;
    assert_eq!(answer.status, 200);
    let totals = answer.body;
    assert_eq!(totals["accounts"], 2);
    assert_eq!(totals["servers"], 2);
    assert_eq!(totals["posts"], 2);
    assert_eq!(totals["searchingServers"], 1);
    let history = totals["history"].as_array().unwrap();
    assert!((150..=202).contains(&history.len()), "{}", history.len());
    assert!(history.is_sorted_by_key(|point| point[0].as_i64()));
    assert_eq!(history.last().unwrap().as_array().unwrap()[1..], [2, 2]);
    // Against the count of a week ago, which was 1 and 1.
    assert_eq!(totals["week"], json!({ "accounts": 1, "servers": 1 }));
    // Thirty days, today last. The post of the day before is counted there.
    let days = totals["postsByDay"].as_array().unwrap();
    assert_eq!(days.len(), 30);
    assert!(days.is_sorted_by_key(|day| day[0].as_str()));
    let counted: Vec<_> = days.iter().map(|day| day[1].as_i64().unwrap()).collect();
    assert_eq!(counted[27..], [0, 1, 1]);
    assert_eq!(counted.iter().sum::<i64>(), 2);
    // Counted once, however often it is asked for.
    sqlx::query("DELETE FROM accounts")
        .execute(provider.db())
        .await
        .unwrap();
    let (_, answer) = send("GET", &url, vec![], Default::default()).await;
    assert_eq!(answer.body, totals);
}
