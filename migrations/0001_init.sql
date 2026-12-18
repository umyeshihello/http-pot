-- Every HTTP request that hits the pot.
CREATE TABLE IF NOT EXISTS requests (
    id            uuid PRIMARY KEY,
    ts            timestamptz NOT NULL DEFAULT now(),
    ip            inet,
    country       text,
    method        text NOT NULL,
    host          text,
    path          text NOT NULL,
    query         text,
    user_agent    text,
    headers       jsonb NOT NULL DEFAULT '{}'::jsonb,
    body          text,
    body_len      integer NOT NULL DEFAULT 0,
    -- which disruption tactic was served (login, bait_env, tarpit_drip, gzip_bomb, maze, ...)
    tactic        text NOT NULL,
    flagged       boolean NOT NULL DEFAULT false,
    -- filled in when a held-open connection finally ends
    held_secs     double precision,
    held_bytes    bigint
);

CREATE INDEX IF NOT EXISTS requests_ts_idx     ON requests (ts DESC);
CREATE INDEX IF NOT EXISTS requests_ip_idx     ON requests (ip);
CREATE INDEX IF NOT EXISTS requests_tactic_idx ON requests (tactic);

-- Anything typed into a fake login form.
CREATE TABLE IF NOT EXISTS credentials (
    id          bigserial PRIMARY KEY,
    ts          timestamptz NOT NULL DEFAULT now(),
    request_id  uuid REFERENCES requests (id) ON DELETE CASCADE,
    ip          inet,
    country     text,
    path        text NOT NULL,
    portal      text NOT NULL,
    username    text,
    password    text,
    form        jsonb NOT NULL DEFAULT '{}'::jsonb,
    user_agent  text,
    -- true when the attacker replayed a honeytoken we planted in a bait file
    canary_hit  boolean NOT NULL DEFAULT false
);

CREATE INDEX IF NOT EXISTS credentials_ts_idx ON credentials (ts DESC);
CREATE INDEX IF NOT EXISTS credentials_ip_idx ON credentials (ip);
