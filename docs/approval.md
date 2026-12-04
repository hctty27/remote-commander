# Operation approval foundation

The internal/approval package is an in-memory model plus a PostgreSQL repository, not a deployed approval service. No remote writes or commands are enabled.

An approval binds the authenticated issuer and subject, device ID, device credential generation, operation kind, and exact validated argument bytes. Length framing prevents ambiguous concatenation. Approvals are limited to ten minutes, require an explicit reviewer decision, reject changed arguments or targets, and can be consumed only once. Rejection and expiry are terminal for use. The model does not authenticate reviewers; the repository durably stores approval metadata and a fingerprint.

Before wiring any execution: authenticated named admin review UI; display the exact operation and arguments in a safe format; enforce device-side policy and explicit per-operation grants; recheck credential generation and current authorization before dispatch; bind approval consumption and audit to the dispatch record; handle disconnects and uncertain execution without automatic replay. A shared admin token alone is not sufficient for named reviewer identity. Never treat a tool-supplied approval flag as proof.

The current admin page adds grant/revoke read-access controls and paginated audit browsing. It continues to use the administrator bearer token. The UI does not offer remote command approval yet.

Migration 0004 adds durable approval state. Atomic conditional updates bind exact operation fingerprints, expected state and database-clock expiry. Successful state transitions and audit inserts share a SQL statement. Only metadata and fingerprints are stored, not raw arguments. No HTTP/MCP route or execution invokes the repository. Named authenticated review, secure argument presentation, current grant/device-generation revalidation and dispatch transaction remain pending. Tests cover database reconnect, mismatch, rejection, expiry and concurrent single consumption.
