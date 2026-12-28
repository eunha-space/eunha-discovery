# Eunha discovery

A discovery provider for the fediverse: a [Fediverse Auxiliary Service
Provider][spec] (FASP) that servers register with so that their members can
search for accounts and posts the server has never seen. Eunha Space runs it for the
instances it hosts.

It offers five capabilities, all at version 0.1:

- `data_sharing`: it subscribes to the accounts and posts a server hears of, asks
  for those it already has, and fetches each from its origin.
- `account_search`: it searches the accounts it has indexed.
- `follow_recommendation`: it answers, with nobody yet.
- `post_search`: it searches the posts it has indexed. The specifications have no
  such capability: this one is described in [post_search.md](post_search.md).
- `post_responses`: it says which public posts reply to or repost a post. This one is
  its own as well: see [post_responses.md](post_responses.md).

[spec]: https://github.com/mastodon/fediverse_auxiliary_service_provider_specifications

## Running it

It needs PostgreSQL 16 or newer, for `pg_trgm` and nothing beyond it:

```sql
CREATE DATABASE discovery OWNER discovery TEMPLATE template0 ENCODING 'UTF8'
    LOCALE_PROVIDER builtin BUILTIN_LOCALE 'C.UTF-8' LOCALE 'C';
```

`LOCALE_PROVIDER builtin` is PostgreSQL 17's; on 16, use an ICU or a libc UTF-8
locale. In the plain `C` locale, `pg_trgm` sees no letters outside ASCII. A
Korean name is then still found by any part of it, but not by a term that is
close to it, and the provider says so in its log when it starts.

Copy *discovery.example.toml*, which explains each setting, and:

```sh
cargo run --release -- --config discovery.toml
```

Set `landing_page` to an HTML file to say at the base URL what the provider is and
how to opt out: its requests carry that address in their `User-Agent`, so
administrators of other servers will look there. With `public_statistics`,
it counts every five minutes how many accounts a search can find and how many
servers they are on, keeps the counts for a year, and answers anyone who asks for
`/statistics` with those of the last thirty days and how much they changed since a
week ago, how many of those accounts' posts were published on each of these days
(which begin in `statistics_time_zone`), and the number of servers that search. It is off unless
set, as the privacy policy has to allow it.

It applies its migrations when it starts, makes the keys it signs with, and keeps
them in its database. The configuration and the database hold secrets; neither is
ever logged. `RUST_LOG=eunha_discovery=debug` logs why each object is refused.

## How it works

**Registration.** A server registers itself with `POST /registration`, signed with
its instance actor's key, as Mastodon does after 5.0.4 and Eunha does for a
provider its configuration declares. The admission policy decides first
(*src/admission.rs*), so the provider never fetches from a server it does not
serve. It then reads the actor, checks the signature with its key, and makes an
Ed25519 key for that server alone. A new policy is an implementation of
`Admission`.

**Consent.** Only what its owner opted in to is stored: an actor has to say
`discoverable: true`, and a flag that is missing is a no. The specification has a
post's author be `indexable`; here the author has to be discoverable too. Of a post,
its text is stored without markup and folded for searching, for a year from when
it was published, and the URI of the post it replies to; of a repost, whose it is,
when, and the URI of what it reposts, for as long; of an account, only its names.

**Fetching.** Each URI is queued once, however many servers announce it, and
fetched from its origin, which alone can vouch for it. Changes go first, as one
may withdraw consent, then what is new, then re-checks, then backfills. A host is
asked one thing at a time, and left alone for `host_interval_ms` in between and
for longer the more often it fails. Something announced as deleted or changed
while it is being fetched is not stored from that fetch.

A server may announce as deleted an account it only dropped its own copy of. The
account is removed all the same, and its origin asked an hour later, unless the
announcing server is the origin.

**Handles.** An account's handle may be at another domain than its server. Once a
week the provider asks a host, by WebFinger, which domain its handles are at, and
believes it once that domain says the same. It asks about one account and takes
the answer for all of the host's.

**Limits.** A server may search 60 times at once and 10 times a second after that,
ask as often again what answers a post,
and a domain may register 10 times at once and then every 10 seconds. Beyond that
the answer is 429 with `Retry-After`. Announcements are never refused, since one
may withdraw consent.

**Search.** For accounts, a match is a term found anywhere in a name or username, or close to a
word of one. Exact matches come first, then those that begin with the term, then
those that contain it, then the merely similar; among equals, whoever posted most
recently. For posts, a match is the whole term found in the text, the newest first.

**Responses.** What replies to a post is followed down through the replies that are
indexed, 100 deep and 5,000 posts at most. A post indexed before the provider kept
what it replies to says so once it is looked at again, within a week. A server's
backfill has reposts in it only if the server puts them there, as Eunha does while
`post_responses` is on; of any other, only reposts made since are known.

## Tests

```sh
ops/test.sh
```

This starts a PostgreSQL and a Redis of its own, and runs a real Eunha against the
provider: `EUNHA_BIN`, or a build of the Eunha checkout at `EUNHA_DIR`, by default
one beside this. With `WITHOUT_EUNHA=1` it leaves that test, and Redis, out. The
tests make their databases with PostgreSQL 17's builtin locale provider, so they
need 17 or newer; `PG_BIN` names its programs' directory.

What the specifications require of a provider, and the test that checks it. Tests
are in *tests/provider.rs* unless another file is named.

| Requirement | Test |
| --- | --- |
| **Protocol basics** | |
| Paths are relative to the base URL, whatever path it has | all of them: the provider under test is at `/fasp` |
| HTTPS, except in development | none: `Config::validate` refuses a plain `http` base URL, and only `https` URIs are fetched |
| Requests carry a SHA-256 `content-digest` | `asks_a_server_for_data_only_while_it_shares_data` |
| Requests are signed with the identifier exchanged as `keyid` | `asks_a_server_for_data_only_while_it_shares_data` (that the signature holds), `a_real_eunha_shares_searches_and_withdraws` in *tests/eunha_space.rs* (the `keyid`) |
| Signatures are verified, and 401 answers one that fails | `answers_only_requests_signed_by_a_registered_server` |
| Answers are signed over `@status` and `content-digest` | every call a test makes as a server |
| 429 with `Retry-After` where rate limits are imposed | `slows_down_a_server_that_searches_too_often` |
| **Registration** | |
| A key pair and identifier for each server | `registers_only_the_servers_it_admits` |
| Discovering the base URL by nodeinfo, posting to the server's `/registration`, showing the fingerprint | not applicable: servers register themselves, and nobody by hand |
| Activation answers 204, or 404 for an unknown capability; deactivation 204 | `answers_only_requests_signed_by_a_registered_server` |
| No calls belonging to a capability that is off | `asks_a_server_for_data_only_while_it_shares_data` |
| **Provider info** | |
| `name`, `privacyPolicy` and `capabilities`, in the shapes given | `answers_only_requests_signed_by_a_registered_server` |
| **Data sharing** | |
| Content is deduplicated | `indexes_only_what_opted_in_and_only_once` |
| `to` is checked for the public | `indexes_only_what_opted_in_and_only_once`, `a_post_has_to_be_addressed_to_the_public` in *src/object.rs* |
| Only accounts that opted in are stored (`discoverable`), and posts of authors who did (FEP-5feb's `indexable`) | `indexes_only_what_opted_in_and_only_once`, `an_account_has_to_say_it_is_discoverable` in *src/object.rs* |
| Subscriptions and backfill requests have the keys required | `asks_a_server_for_data_only_while_it_shares_data` |
| A continuation's body is empty, and it is asked for only when there is more | `asks_a_server_for_data_only_while_it_shares_data` |
| Announcements are answered 204 | `indexes_only_what_opted_in_and_only_once` |
| Fetches are signed, by RFC 9421 and by draft-cavage | `knocks_twice_and_remembers_which_door_opened` |
| The newer scheme is tried again periodically | `knocks_twice_and_remembers_which_door_opened` |
| An actor at `/actor` with the key, its `inbox` and `outbox`, and WebFinger | `knocks_twice_and_remembers_which_door_opened` |
| Everything is checked again within a week, and changes applied | `looks_again_within_a_week` |
| **Account search** | |
| `term` is required, or 422 | `searches_by_relevance_in_any_script` |
| 200 with actor URIs, the most relevant first | `searches_by_relevance_in_any_script` |
| `language` filters by RFC 4647's basic filtering | `searches_by_relevance_in_any_script` |
| A `Link` to the next page when there are more results | `searches_by_relevance_in_any_script` |
| **Post search** (*post_search.md*) | |
| Posts that say the term, the newest first, while their author lets posts be searched | `finds_posts_by_what_they_say_while_their_author_lets_them` |
| **Post responses** (*post_responses.md*) | |
| Public replies, replies to those, and reposts, while their author lets posts be searched and they are not deleted | `says_what_answers_a_post_while_its_author_lets_it` |
| `uri` is required, or 422; a `Link` to the next page when there are more | `says_what_answers_a_post_while_its_author_lets_it` |
| **Follow recommendation** | |
| `accountUri` is required, or 422; otherwise 200 with an array | `searches_by_relevance_in_any_script` |

In an account search, `language` finds only accounts with an indexed post in that language, so one whose
owner is discoverable but not `indexable` is not found with it.

## License

[GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`), as
Eunha's. Whoever runs a changed copy as a service offers its source to those it
serves.
