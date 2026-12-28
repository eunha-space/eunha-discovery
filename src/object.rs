//! What a fetched document is to the provider: an account, a post or a repost
//! that may be indexed, or nothing it may keep.

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;

#[derive(Debug, PartialEq)]
pub enum Object {
    Account(Account),
    Post(Post),
    Repost(Repost),
    /// Nothing that may be indexed, and why.
    Refused(&'static str),
}

#[derive(Debug, PartialEq)]
pub struct Account {
    pub username: String,
    pub display_name: String,
    pub indexable: bool,
}

#[derive(Debug, PartialEq)]
pub struct Post {
    pub author: String,
    pub language: Option<String>,
    pub published: OffsetDateTime,
    /// What it says, without markup: its title, content warning and content.
    pub text: String,
    /// The URI of the post it replies to.
    pub in_reply_to: Option<String>,
}

#[derive(Debug, PartialEq)]
pub struct Repost {
    pub author: String,
    /// The URI of what is reposted.
    pub post: String,
    pub published: OffsetDateTime,
}

const ACTORS: [&str; 5] = ["Person", "Service", "Group", "Organization", "Application"];
const POSTS: [&str; 7] = [
    "Note", "Article", "Question", "Page", "Image", "Video", "Audio",
];

/// Reads a document whose `id` its origin vouches for. Consent has to be
/// spelled out: a flag that is missing, or anything but `true`, is a no.
pub fn read(document: &Value) -> Object {
    let is = |kinds: &[&str]| {
        kinds
            .iter()
            .any(|kind| contains(&document["type"], &[kind]))
    };
    if is(&ACTORS) {
        read_account(document)
    } else if is(&POSTS) {
        read_post(document)
    } else if is(&["Announce"]) {
        read_repost(document)
    } else {
        Object::Refused("neither an account, a post nor a repost")
    }
}

fn read_account(document: &Value) -> Object {
    if document["discoverable"] != Value::Bool(true) {
        return Object::Refused("not discoverable");
    }
    if document["suspended"] == Value::Bool(true) {
        return Object::Refused("suspended");
    }
    if document["movedTo"].as_str().is_some_and(|m| !m.is_empty()) {
        return Object::Refused("moved");
    }
    let username = text(&document["preferredUsername"], 200);
    if username.is_empty() {
        return Object::Refused("no username");
    }
    Object::Account(Account {
        username,
        display_name: text(&document["name"], 500),
        indexable: document["indexable"] == Value::Bool(true),
    })
}

fn read_post(document: &Value) -> Object {
    let (author, published) = match by_whom_and_when(document, "attributedTo") {
        Ok(found) => found,
        Err(why) => return Object::Refused(why),
    };
    Object::Post(Post {
        author,
        language: language(document),
        published,
        text: ["name", "summary", "content"]
            .into_iter()
            .filter_map(|property| document[property].as_str())
            .map(plain)
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(MAX_TEXT)
            .collect(),
        in_reply_to: reference(&document["inReplyTo"]),
    })
}

fn read_repost(document: &Value) -> Object {
    let (author, published) = match by_whom_and_when(document, "actor") {
        Ok(found) => found,
        Err(why) => return Object::Refused(why),
    };
    match reference(&document["object"]) {
        Some(post) => Object::Repost(Repost {
            author,
            post,
            published,
        }),
        None => Object::Refused("a repost of nothing"),
    }
}

/// Who made something addressed to the public, as its property `by` says, and
/// when; or why it may not be kept.
fn by_whom_and_when(document: &Value, by: &str) -> Result<(String, OffsetDateTime), &'static str> {
    if !contains(
        &document["to"],
        &[
            "https://www.w3.org/ns/activitystreams#Public",
            "as:Public",
            "Public",
        ],
    ) {
        return Err("not public");
    }
    let author = id(&document[by]);
    let origin = |iri: &str| Url::parse(iri).ok().map(|url| url.origin());
    let Some(author) = author else {
        return Err("no author");
    };
    // Its server cannot say what someone elsewhere wrote.
    if origin(author).is_none() || origin(author) != document["id"].as_str().and_then(origin) {
        return Err("by an author elsewhere");
    }
    let Some(published) = document["published"]
        .as_str()
        .and_then(|p| OffsetDateTime::parse(p, &Rfc3339).ok())
    else {
        return Err("no date");
    };
    Ok((author.to_owned(), published.min(OffsetDateTime::now_utc())))
}

/// The one thing a property names, by its URI or as an object; the first URI,
/// of several.
fn id(property: &Value) -> Option<&str> {
    property
        .as_str()
        .or_else(|| property["id"].as_str())
        .or_else(|| property.as_array()?.iter().find_map(Value::as_str))
}

/// The post a property names, if it is one that can be asked about.
fn reference(property: &Value) -> Option<String> {
    let uri = id(property)?;
    let usable = uri.len() <= 2048
        && !uri.contains(|c: char| c.is_control() || c == ' ')
        && Url::parse(uri).is_ok_and(|url| ["http", "https"].contains(&url.scheme()));
    usable.then(|| uri.to_owned())
}

/// How much of a post can be searched, in characters.
const MAX_TEXT: usize = 20_000;

/// HTML as the words a reader sees, a space for any break between them.
fn plain(html: &str) -> String {
    let mut text = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(at) = rest.find(['<', '&']) {
        text.push_str(&rest[..at]);
        rest = &rest[at..];
        if rest.starts_with('<') {
            let Some(end) = rest.find('>') else { break };
            let tag = rest[1..end].trim_start_matches('/');
            let name = tag
                .split(|c: char| !c.is_ascii_alphanumeric())
                .next()
                .unwrap_or_default();
            // Within a line, as around a hashtag's name, a tag parts no words.
            if ![
                "a", "span", "b", "strong", "i", "em", "u", "s", "del", "code",
            ]
            .iter()
            .any(|inline| name.eq_ignore_ascii_case(inline))
            {
                text.push(' ');
            }
            rest = &rest[end + 1..];
        } else {
            let end = rest.bytes().take(12).position(|b| b == b';');
            match end.and_then(|end| Some((entity(&rest[1..end])?, end))) {
                Some((c, end)) => {
                    text.push(c);
                    rest = &rest[end + 1..];
                }
                None => {
                    text.push('&');
                    rest = &rest[1..];
                }
            }
        }
    }
    if !rest.starts_with('<') {
        text.push_str(rest);
    }
    text.split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn entity(name: &str) -> Option<char> {
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        _ => {
            let number = name.strip_prefix('#')?;
            let code = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse().ok()?,
            };
            char::from_u32(code)?
        }
    })
}

/// The language a post is in: the key of the `contentMap` entry that is its
/// content, or of the only one.
fn language(document: &Value) -> Option<String> {
    let map = document["contentMap"].as_object()?;
    let (tag, _) = map
        .iter()
        .find(|(_, content)| **content == document["content"])
        .or_else(|| map.iter().next())?;
    let valid = (2..=35).contains(&tag.len())
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !tag.eq_ignore_ascii_case("und");
    valid.then(|| tag.to_ascii_lowercase())
}

/// Whether a property that may have one value or several has one of `wanted`.
fn contains(property: &Value, wanted: &[&str]) -> bool {
    match property {
        Value::String(one) => wanted.contains(&one.as_str()),
        Value::Array(many) => many
            .iter()
            .filter_map(Value::as_str)
            .any(|v| wanted.contains(&v)),
        _ => false,
    }
}

/// A string as it may be stored: no control characters, no longer than
/// `limit` characters.
fn text(value: &Value, limit: usize) -> String {
    value
        .as_str()
        .unwrap_or_default()
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(limit)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn actor() -> Value {
        json!({
            "id": "https://a.example/users/eunha", "type": "Person",
            "preferredUsername": "eunha", "name": "은하\u{0}", "discoverable": true,
        })
    }

    fn note() -> Value {
        json!({
            "id": "https://a.example/notes/1", "type": "Note",
            "attributedTo": "https://a.example/users/eunha",
            "to": ["https://www.w3.org/ns/activitystreams#Public"],
            "published": "2026-12-01T00:00:00Z",
            "content": "안녕", "contentMap": {"ko-KR": "안녕"},
        })
    }

    #[test]
    fn an_account_has_to_say_it_is_discoverable() {
        assert_eq!(
            read(&actor()),
            Object::Account(Account {
                username: "eunha".into(),
                display_name: "은하".into(),
                indexable: false,
            })
        );
        for flag in [json!(false), json!(null), json!("true"), json!(1)] {
            let mut document = actor();
            document["discoverable"] = flag;
            assert_eq!(read(&document), Object::Refused("not discoverable"));
        }
        let mut absent = actor();
        absent.as_object_mut().unwrap().remove("discoverable");
        assert_eq!(read(&absent), Object::Refused("not discoverable"));
        for (key, value) in [
            ("suspended", json!(true)),
            ("movedTo", json!("https://b.example/u")),
        ] {
            let mut document = actor();
            document[key] = value;
            assert!(matches!(read(&document), Object::Refused(_)));
        }
    }

    #[test]
    fn a_post_has_to_be_addressed_to_the_public() {
        let Object::Post(post) = read(&note()) else {
            panic!("refused a public post")
        };
        assert_eq!(post.author, "https://a.example/users/eunha");
        assert_eq!(post.language.as_deref(), Some("ko-kr"));

        // Quiet public: addressed to followers, with the public in `cc`.
        let mut unlisted = note();
        unlisted["to"] = json!(["https://a.example/users/eunha/followers"]);
        unlisted["cc"] = json!(["https://www.w3.org/ns/activitystreams#Public"]);
        assert_eq!(read(&unlisted), Object::Refused("not public"));

        let mut foreign = note();
        foreign["attributedTo"] = json!("https://b.example/users/x");
        assert_eq!(read(&foreign), Object::Refused("by an author elsewhere"));
    }

    #[test]
    fn a_post_says_what_a_reader_sees() {
        for (html, text) in [
            (
                "<p>안녕<br/>하세요</p><p>둘째 줄</p>",
                "안녕 하세요 둘째 줄",
            ),
            (
                "<p><a href=\"https://a.example/tags/x\">#<span>은하</span></a>를 봐요</p>",
                "#은하를 봐요",
            ),
            (
                "AT&amp;T &lt;b&gt; &#39;x&#x27; &nbsp;&bogus; & R&D",
                "AT&T <b> 'x' &bogus; & R&D",
            ),
            ("a &은하수입니다; b", "a &은하수입니다; b"),
            ("unfinished <a href=", "unfinished"),
            ("nul\u{0}l", "nul l"),
        ] {
            assert_eq!(plain(html), text, "{html}");
        }
        let mut warned = note();
        warned["summary"] = json!("날씨");
        let Object::Post(post) = read(&warned) else {
            panic!("refused a public post")
        };
        assert_eq!(post.text, "날씨 안녕");
    }

    #[test]
    fn a_reply_says_what_it_answers() {
        let answers = |to: Value| {
            let mut reply = note();
            reply["inReplyTo"] = to;
            let Object::Post(post) = read(&reply) else {
                panic!("refused a public post")
            };
            post.in_reply_to
        };
        let post = "https://b.example/notes/9";
        for to in [json!(post), json!({"id": post}), json!([post])] {
            assert_eq!(answers(to).as_deref(), Some(post));
        }
        for to in [json!(null), json!(""), json!("tag:b"), json!("ftp://b/1")] {
            assert_eq!(answers(to), None);
        }
    }

    #[test]
    fn a_repost_has_to_be_public_and_its_authors_own() {
        let announce = json!({
            "id": "https://a.example/notes/2/activity", "type": "Announce",
            "actor": "https://a.example/users/eunha",
            "to": ["https://www.w3.org/ns/activitystreams#Public"],
            "published": "2026-12-01T00:00:00Z",
            "object": "https://b.example/notes/9",
        });
        let Object::Repost(repost) = read(&announce) else {
            panic!("refused a public repost")
        };
        assert_eq!(repost.author, "https://a.example/users/eunha");
        assert_eq!(repost.post, "https://b.example/notes/9");
        for (key, value) in [
            ("to", json!(["https://a.example/users/eunha/followers"])),
            ("actor", json!("https://b.example/users/x")),
            ("object", json!(null)),
            ("published", json!(null)),
        ] {
            let mut other = announce.clone();
            other[key] = value;
            assert!(matches!(read(&other), Object::Refused(_)), "{key}");
        }
    }

    #[test]
    fn a_tombstone_is_nothing_to_keep() {
        assert!(matches!(
            read(&json!({"id": "https://a.example/1", "type": "Tombstone"})),
            Object::Refused(_)
        ));
    }
}
