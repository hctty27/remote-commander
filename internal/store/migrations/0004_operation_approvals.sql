CREATE TABLE operation_approvals (
 id TEXT PRIMARY KEY,
 issuer TEXT NOT NULL,
 subject TEXT NOT NULL,
 device_id TEXT NOT NULL,
 operation_kind TEXT NOT NULL,
 fingerprint BYTEA NOT NULL CHECK (octet_length(fingerprint)=32),
 state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','approved','rejected','consumed')),
 reviewer TEXT NOT NULL DEFAULT '',
 created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
 expires_at TIMESTAMPTZ NOT NULL,
 decided_at TIMESTAMPTZ,
 consumed_at TIMESTAMPTZ
);
CREATE INDEX operation_approvals_expiry_idx ON operation_approvals(expires_at);
CREATE INDEX operation_approvals_device_idx ON operation_approvals(device_id,created_at DESC);
