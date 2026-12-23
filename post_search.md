# Post search

Specification identifier: `post_search`, version 0.1

This is not one of the [FASP specifications][spec], which search accounts alone. It
follows their `account_search` as closely as it can, and depends on `data_sharing`
as that does. The key words MUST, MUST NOT and MAY are those of RFC 2119.

[spec]: https://github.com/mastodon/fediverse_auxiliary_service_provider_specifications

## Consent

A provider MUST search only posts that are addressed to the public in `to` and
whose author's actor says `indexable: true` (FEP-5feb), and MUST stop showing a
post once it learns that the post is deleted or that its author withdrew that. A
flag that is missing is a no. This provider asks for `discoverable: true` as well.

## Searching

A server that has the capability enabled asks, signing the request as it signs
every other:

```http
GET /post_search/v0/search?term=milky%20way&limit=20
```

- `term` is required. A post matches when it says the whole of it, but for case,
  the width of letters and spacing.
- `limit` MAY say how many results are wanted: 20 without it, and 100 at most.
- `language` MAY name a language, matched to the post's by RFC 4647's basic
  filtering.

The answer is 200 with a JSON array of the posts' ActivityPub URIs, the newest
first:

```json
["https://fedi.example/users/eunha/statuses/2"]
```

When there are more, a `Link` header with `rel="next"` names the next page. A
request without a `term` is answered 422.

The provider answers with URIs and nothing of what the posts say. The server
fetches each from its origin, which alone can vouch for it, and applies its own
rules and its member's blocks before showing it. The server MUST NOT tell the
provider who is searching, and the provider MUST NOT keep what was searched for.
