CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- The key the provider signs its fetches with, as its own `/actor`. Not one
-- of the keys exchanged with servers. One row, made at the first start.
CREATE TABLE actor_key (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    private_key_pem text NOT NULL,
    public_key_pem text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- The fediverse servers registered here. `id` is the `serverId` they sign
-- their requests with.
CREATE TABLE servers (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    domain text NOT NULL UNIQUE,
    base_url text NOT NULL,
    -- What the server knows this provider by: the `keyid` of requests to it.
    fasp_id text NOT NULL,
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    private_key_pem text NOT NULL,
    -- How the admission policy names the server, which outlives a change of
    -- its domain, and whether the policy still admits it.
    admission_ref text NOT NULL,
    admitted boolean NOT NULL DEFAULT true,
    -- When to next ask the server for what data sharing still lacks: null
    -- when nothing is missing.
    sharing_due_at timestamptz,
    sharing_failures integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE server_capabilities (
    server_id uuid NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    capability text NOT NULL,
    enabled_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, capability)
);

CREATE TABLE subscriptions (
    server_id uuid NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    category text NOT NULL CHECK (category IN ('account', 'content')),
    remote_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, category)
);

CREATE TABLE backfills (
    server_id uuid NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    category text NOT NULL CHECK (category IN ('account', 'content')),
    remote_id text NOT NULL,
    received integer NOT NULL DEFAULT 0,
    -- Whether the server said it has more, and nobody asked for it yet.
    more boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, category)
);

-- What each host fetched from is like: the signature scheme it accepts, the
-- domain its accounts' handles are at when that is another, and when it may be
-- asked again.
CREATE TABLE hosts (
    host text PRIMARY KEY,
    scheme text CHECK (scheme IN ('rfc9421', 'cavage')),
    scheme_seen_at timestamptz,
    handle_domain text,
    handle_domain_due_at timestamptz NOT NULL DEFAULT now(),
    not_before timestamptz NOT NULL DEFAULT now(),
    failures integer NOT NULL DEFAULT 0
);

-- URIs to fetch, each once however many servers announce it. `generation` is
-- new when an announcement says the object changed or went, so that an answer
-- fetched before the change is not stored after it: from a sequence, for a
-- row deleted and queued again to differ too.
CREATE SEQUENCE fetch_generation;
CREATE TABLE fetch_queue (
    uri text PRIMARY KEY,
    host text NOT NULL REFERENCES hosts(host),
    -- 0 a change, which may withdraw consent; 1 something new; 2 a re-check;
    -- 3 a backfill.
    priority smallint NOT NULL,
    due_at timestamptz NOT NULL DEFAULT now(),
    generation bigint NOT NULL DEFAULT nextval('fetch_generation'),
    attempts integer NOT NULL DEFAULT 0,
    -- For a post, the author who has to be looked at first.
    awaits text
);
CREATE INDEX fetch_queue_by_host ON fetch_queue (host, priority, due_at);

-- Accounts whose actor said `discoverable: true` when last fetched, and no
-- others.
CREATE TABLE accounts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    uri text NOT NULL UNIQUE,
    host text NOT NULL,
    -- What follows the @ in its handle: `host`, or another domain.
    domain text NOT NULL,
    username text NOT NULL,
    display_name text NOT NULL,
    -- Whether the author lets their posts be searched (FEP-5feb).
    indexable boolean NOT NULL,
    checked_at timestamptz NOT NULL DEFAULT now(),
    username_key text NOT NULL GENERATED ALWAYS AS (lower(normalize(username, NFKC))) STORED,
    handle_key text NOT NULL GENERATED ALWAYS AS (lower(normalize(username || '@' || domain, NFKC))) STORED,
    name_key text NOT NULL GENERATED ALWAYS AS (lower(normalize(display_name, NFKC))) STORED
);
CREATE INDEX accounts_username_trgm ON accounts USING gin (username_key gin_trgm_ops);
CREATE INDEX accounts_handle ON accounts (handle_key text_pattern_ops);
CREATE INDEX accounts_name_trgm ON accounts USING gin (name_key gin_trgm_ops);
CREATE INDEX accounts_checked_at ON accounts (checked_at);
CREATE INDEX accounts_host ON accounts (host);

-- Public posts by indexed accounts that are `indexable`: when and in which
-- language, never what they say. They tell which languages an account posts
-- in and how recently, and go with their author.
CREATE TABLE posts (
    uri text PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    language text,
    published_at timestamptz NOT NULL,
    checked_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX posts_by_account ON posts (account_id, published_at DESC);
CREATE INDEX posts_published_at ON posts (published_at);
CREATE INDEX posts_checked_at ON posts (checked_at);
