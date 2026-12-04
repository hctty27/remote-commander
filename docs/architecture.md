# Architecture

## Components

- **Control plane:** Go HTTP service. It exposes the MCP endpoint and accepts outbound Agent connections.
- **Agent:** Go process on each managed Windows/Linux device. It initiates a TLS WebSocket connection to the control plane.
- **MCP gateway:** Official Go MCP SDK with Streamable HTTP transport.
- **PostgreSQL:** Persistent device metadata, credential hashes, pairing-token hashes and revocation state.
- **Device registry:** Uses a repository interface backed by PostgreSQL; active WebSocket session IDs remain in process memory.

## Identity and pairing

1. An administrator calls `POST /api/pairings` with the admin bearer token.
2. The control plane creates a 256-bit random token and stores only its SHA-256 hash with an expiry.
3. The Agent submits the pairing token and device metadata to `POST /api/agent/pair` over HTTPS.
4. A database transaction marks the pairing token used and inserts the device with a new independent random credential hash. If either operation fails, the transaction rolls back.
5. The raw device credential is returned once and saved by the Agent in the current user's OS config directory.
6. The Agent connects to `/agent/connect` over WSS using the device credential in the Authorization header.
7. The control plane hashes the presented credential and looks up an active, non-revoked device before accepting the WebSocket.
8. Revocation marks the credential invalid; the next heartbeat causes the active connection to close.

The built-in `/admin` page requests pairing tokens and displays generated QR images. The QR opens `/pair#token=...`; browser code reads the fragment and removes it from the address bar before displaying the token. No pairing token is sent in the page request.

Pairing tokens and device credentials never appear in URL query strings. Pairing tokens are short-lived and single-use. Only hashes are stored in PostgreSQL.

## Network flows

1. MCP clients call `POST /mcp` over HTTPS with a temporary static bearer token.
2. Agents initiate WSS connections; no inbound ports are required on managed devices.
3. Agents send bounded heartbeat messages at a configurable interval.
4. MCP tools expose read-only device inventory and status.

## Persistence

- Migrations are embedded in the server binary and tracked in `schema_migrations`.
- The service uses an existing PostgreSQL database; Compose does not create a second database server.
- On startup, devices are marked offline before Agents reconnect, avoiding stale online status after a process restart.
- Credential values are never persisted in plaintext.

## Trust boundaries and production hardening

Before remote file or command tools are enabled:

1. Implement OAuth 2.1 authorization code flow with PKCE for MCP clients.
2. Publish RFC 9728 Protected Resource Metadata and Authorization Server Metadata.
3. Bind issued access tokens to the MCP resource/audience and enforce scopes.
4. Add user identities, role-based access control and admin sessions.
5. Add per-device capability grants and path/command policies.
6. Add explicit approvals for writes and command execution.
7. Add append-only audit records for tool requests and Agent results.
8. Add deadlines, cancellation, output truncation and resource limits.
9. Run Agents as unprivileged OS accounts and isolate high-risk operations.

## Domain

The canonical public origin is `https://remote-commander.hcsi.cc`. The application does not manage DNS or TLS; deployment will connect this origin to the Hong Kong reverse proxy only after GitHub development and test stages are complete.
