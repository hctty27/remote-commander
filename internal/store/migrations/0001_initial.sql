CREATE TABLE devices (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    os              TEXT NOT NULL DEFAULT '',
    architecture    TEXT NOT NULL DEFAULT '',
    agent_version   TEXT NOT NULL DEFAULT '',
    credential_hash BYTEA NOT NULL UNIQUE,
    connected       BOOLEAN NOT NULL DEFAULT FALSE,
    connected_at    TIMESTAMPTZ,
    last_seen_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at      TIMESTAMPTZ
);

CREATE INDEX devices_connected_idx ON devices (connected);
CREATE INDEX devices_last_seen_idx ON devices (last_seen_at DESC);

CREATE TABLE pairing_codes (
    token_hash  BYTEA PRIMARY KEY,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX pairing_codes_expires_idx ON pairing_codes (expires_at);
