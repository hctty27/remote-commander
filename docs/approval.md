# Operation approval foundation

The internal/approval package is a tested-in-CI, in-memory state model, not a deployed approval service. No remote writes or commands are enabled.

An approval binds the authenticated issuer and subject, device ID, device credential generation, operation kind, and exact validated argument bytes. Length framing prevents ambiguous concatenation. Approvals are limited to ten minutes, require an explicit reviewer decision, reject changed arguments or targets, and can be consumed only once. Rejection and expiry are terminal for use. The package does not authenticate reviewers or store approval records durably.

Before wiring any execution: implement PostgreSQL-backed state with atomic transitions; authenticated named admin review UI; display the exact operation and arguments in a safe format; enforce device-side policy and explicit per-operation grants; recheck credential generation and current authorization before dispatch; bind approval consumption and audit to the dispatch record; handle disconnects and uncertain execution without automatic replay. A shared admin token alone is not sufficient for named reviewer identity. Never treat a tool-supplied approval flag as proof.

The current admin page adds grant/revoke read-access controls and paginated audit browsing. It continues to use the administrator bearer token. The UI does not offer remote command approval yet.
