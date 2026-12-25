-- Written in the SQL subset that SQLite and PostgreSQL share.
-- Timestamps are RFC 3339 text in UTC. Documents are JSON text.

CREATE TABLE services (
    id         TEXT PRIMARY KEY,
    slug       TEXT NOT NULL UNIQUE,
    doc        TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE revisions (
    id         TEXT PRIMARY KEY,
    service_id TEXT NOT NULL REFERENCES services (id) ON DELETE CASCADE,
    number     BIGINT NOT NULL,
    status     TEXT NOT NULL,
    doc        TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (service_id, number)
);

CREATE TABLE servers (
    id         TEXT PRIMARY KEY,
    slug       TEXT NOT NULL UNIQUE,
    doc        TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE consumers (
    id         TEXT PRIMARY KEY,
    slug       TEXT NOT NULL UNIQUE,
    doc        TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Consumer API keys and operator tokens. Only a SHA-256 of the secret is stored.
CREATE TABLE credentials (
    id         TEXT PRIMARY KEY,
    hash       TEXT NOT NULL UNIQUE,
    doc        TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Upstream credentials, sealed with AES-256-GCM. `origin` is the only origin they may be sent to.
CREATE TABLE secrets (
    service_id TEXT PRIMARY KEY REFERENCES services (id) ON DELETE CASCADE,
    origin     TEXT NOT NULL,
    sealed     TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE audit (
    chain   TEXT NOT NULL,
    seq     BIGINT NOT NULL,
    at      TEXT NOT NULL,
    kind    TEXT NOT NULL,
    actor   TEXT NOT NULL,
    action  TEXT NOT NULL,
    target  TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail  TEXT NOT NULL,
    hash    TEXT NOT NULL,
    PRIMARY KEY (chain, seq)
);
CREATE INDEX audit_at ON audit (at);

CREATE TABLE counters (
    name   TEXT NOT NULL,
    bucket BIGINT NOT NULL,
    n      BIGINT NOT NULL,
    PRIMARY KEY (name, bucket)
);

-- Confirmation tokens that have been redeemed, so each works once.
CREATE TABLE redeemed (
    nonce      TEXT PRIMARY KEY,
    expires_at BIGINT NOT NULL
);

CREATE TABLE meta (
    name  TEXT PRIMARY KEY,
    value BIGINT NOT NULL
);
INSERT INTO meta (name, value) VALUES ('epoch', 1), ('drift_checked_at', 0);
