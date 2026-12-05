CREATE TABLE account_device_capabilities (
 issuer TEXT NOT NULL,
 subject TEXT NOT NULL,
 device_id TEXT NOT NULL,
 credential_hash BYTEA NOT NULL CHECK (octet_length(credential_hash)=32),
 capability TEXT NOT NULL CHECK (capability IN ('runtime:read','catalog:read')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 PRIMARY KEY (issuer, subject, device_id, capability),
 FOREIGN KEY (issuer, subject, device_id) REFERENCES account_device_grants(issuer, subject, device_id) ON DELETE CASCADE
);
