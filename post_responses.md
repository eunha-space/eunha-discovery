# Post responses

Specification identifier: `post_responses`, version 0.1

A server hears of a reply to a post, or a repost of it, only when it was sent one,
so two servers show the same public thread differently. With this capability a
server asks which public replies and reposts others have heard of.

This is not one of the [FASP specifications][spec]. It follows their
`account_search` as closely as it can, and depends on `data_sharing` as that does:
what a provider answers with is what servers announced to it, reposts (`Announce`
activities) included. The key words MUST, MUST NOT and MAY are those of RFC 2119.

[spec]: https://github.com/mastodon/fediverse_auxiliary_service_provider_specifications

## Consent

A provider MUST answer only with replies and reposts that are addressed to the
public in `to` and whose author's actor says `indexable: true` (FEP-5feb), and MUST
stop once it learns that one is deleted or undone, or that its author withdrew
that. A flag that is missing is a no. This provider asks for `discoverable: true`
as well. Of the post they answer it keeps the URI alone, whoever wrote it.

Likes and emoji reactions are left out: servers do not announce them, and nothing
says that whoever made one lets it be collected.

## Asking

A server that has the capability enabled asks, signing the request as it signs
every other:

```http
GET /post_responses/v0/replies?uri=https%3A%2F%2Ffedi.example%2Fnotes%2F1&limit=100
GET /post_responses/v0/reposts?uri=https%3A%2F%2Ffedi.example%2Fnotes%2F1&limit=100
```

- `uri` is required: the post's ActivityPub `id`.
- `limit` MAY say how many results are wanted: 20 without it, and 100 at most.
- `offset` MAY say how many to pass over.

The answer is 200 with a JSON array of ActivityPub URIs:

```json
["https://social.example/users/eunha/statuses/2"]
```

`replies` are the replies to the post and the replies to those, the oldest first. A
reply the provider does not have hides the ones below it. `reposts` are the
`Announce` activities, not the accounts that made them, the newest first. An array
is empty when nothing is known, whether or not there is such a post.

When there are more, a `Link` header with `rel="next"` names the next page. A
request without a `uri` is answered 422.

The provider's word proves nothing. The server fetches each URI from its origin,
which alone can vouch for it, and applies its own rules and its member's blocks
before showing it. The server MUST ask only about posts that are public or unlisted,
and MUST NOT tell the provider who is reading. The provider MUST NOT keep which
posts were asked about.
