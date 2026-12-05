# Roadmap

## Phase 1 — Repository foundation

- [x] Go control-plane and Agent entry points
- [x] Environment configuration validation
- [x] Health and readiness endpoints
- [x] Authenticated Agent WebSocket connection
- [x] Agent heartbeat and reconnect loop
- [x] Read-only MCP tools: list devices and get device status
- [x] GitHub Actions test/build workflow

## Phase 2 — Identity and persistence

- [x] PostgreSQL schema and repository layer
- [x] Automatic, versioned SQL migrations
- [x] One-time, expiring device pairing token API
- [x] Atomic single-use pairing redemption
- [x] Per-device random credentials (hashes only in PostgreSQL)
- [x] Device credential revocation
- [x] Agent local credential persistence
- [x] PostgreSQL integration tests in CI
- [x] Browser-based QR pairing UI
- [ ] OAuth 2.1 authorization server for MCP clients
- [ ] Protected Resource Metadata and Authorization Server Metadata
- [ ] OAuth client consent, scopes and refresh-token rotation
- [ ] User login and admin session management (named OAuth admin API implemented; interactive login/session and provider registration pending)

## Phase 3 — Remote capabilities

- [ ] Request/response multiplexing over Agent WebSocket (negotiated realtime RPC, local opt-in and runtime MCP tool verified in CI #74)
- [ ] File listing, metadata and bounded file reads (opt-in single shared directory catalog, bounded metadata and literal filename search implemented; CI passed at 57d7fbd; no recursive paths or content reads)
- [ ] File upload/download with chunking and resumability
- [ ] Command execution with explicit device_id
- [ ] Long-running process lifecycle and output streaming
- [ ] Cancellation, deadlines and output-size limits

## Phase 4 — Policy and administration

- [ ] Device and user management UI
- [ ] Per-device permissions and capability grants (OAuth account-scoped read grants implemented; write grants pending)
- [ ] Approval workflow for write and execution operations (in-memory model and PostgreSQL approval repository added; named OAuth reviewer metadata API added; metadata review UI added; decision UI, exact argument review, live authorization and dispatch pending)
- [ ] Append-only audit log and export (database audit events and administrator cursor query implemented; audit browsing UI added; export, retention and named admin identities pending)
- [ ] Agent service installation for Windows and Linux (native SCM, systemd template and local checksum-verified registration helpers added; live lifecycle verification pending)
- [ ] Agent update and rollback strategy

## Phase 5 — Release and deployment

- [x] Cross-platform build matrix (verified in CI #65)
- [x] Native Windows Agent tests and SHA-256 build artifacts (CI #65; tagged release still pending)
- [ ] Container image publication to GHCR (tag-gated pipeline configured; container smoke test and first release pending)
- [ ] SBOM and dependency scanning
- [ ] End-to-end MCP client compatibility tests
- [ ] Weak-network and reconnect tests
- [ ] Deploy to Hong Kong server
- [ ] Configure `remote-commander.hcsi.cc` and verify HTTPS/WSS
