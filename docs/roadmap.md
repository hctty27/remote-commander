# Roadmap

## Phase 1 — Repository foundation

- [x] Go control-plane and Agent entry points
- [x] Environment configuration validation
- [x] Health and readiness endpoints
- [x] Authenticated Agent WebSocket connection
- [x] Agent heartbeat and reconnect loop
- [x] Read-only MCP tools: list devices and get device status
- [x] GitHub Actions test/build workflow
- [ ] Verify CI on GitHub Actions

## Phase 2 — Identity and persistence

- [ ] PostgreSQL schema and repository layer
- [ ] One-time device pairing codes and QR pairing flow
- [ ] Per-device credentials, rotation and revocation
- [ ] OAuth 2.1 authorization server for MCP clients
- [ ] Protected Resource Metadata and Authorization Server Metadata
- [ ] User login and admin session management

## Phase 3 — Remote capabilities

- [ ] Request/response multiplexing over Agent WebSocket
- [ ] File listing, metadata and bounded file reads
- [ ] File upload/download with chunking and resumability
- [ ] Command execution with explicit device_id
- [ ] Long-running process lifecycle and output streaming
- [ ] Cancellation, deadlines and output-size limits

## Phase 4 — Policy and administration

- [ ] Device and user management UI
- [ ] Per-device permissions and capability grants
- [ ] Approval workflow for write and execution operations
- [ ] Audit log and export
- [ ] Agent service installation for Windows and Linux
- [ ] Agent update and rollback strategy

## Phase 5 — Release and deployment

- [ ] Cross-platform build matrix
- [ ] Container image publication to GHCR
- [ ] SBOM and dependency scanning
- [ ] End-to-end MCP client compatibility tests
- [ ] Weak-network and reconnect tests
- [ ] Deploy to Hong Kong server
- [ ] Configure `remote-commander.hcsi.cc` and verify HTTPS/WSS
