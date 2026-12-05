# Remote Commander product roadmap (approved direction, 2026-12-04)

Goal: self-hosted, open-source Go control plane and native Go Agents, with PostgreSQL and one standards-based MCP endpoint. Build core Desktop Commander parity first, then structured server operations. All listed future features require implementation and verification; this document is not a release claim.

| Milestone | Scope | Acceptance gate |
|---|---|---|
| v0.2 | Independent account identity, OAuth, device and operation grants, named reviewers, auditable approval/dispatch | Real client OAuth flows, cross-account/device deny tests, exact operation approval, revocation and replay tests |
| v0.3 | Bounded file reads, directory tree, content/name search, precise editing, create/move/copy/delete, resumable transfer, snapshots | Explicit local shared roots and per-operation grants; platform-native path and special-file safety tests; output/time limits; approvals for mutations |
| v0.4 | Command execution and persistent interactive terminal, process management, cancellation | Explicit device and session ownership, least-privileged OS execution, PTY/ConPTY tests, resource limits, no replay on disconnect |
| v0.5 | Windows SCM/Linux systemd lifecycle, signed installation and rollback | Native real-host lifecycle and weak network tests, signing and checksum verification, protected credentials |
| v0.6 | Responsive Vue 3/TypeScript/Vite admin UI (Naive UI candidate), device/account/approval/audit management, file browser and xterm.js terminal | Browser security tests, shared authorization and approval engine, mobile layout |
| v0.7 | Structured Docker/Compose, service, Git, network and disk diagnostics; batch operations | Explicit capabilities; no default Docker socket or root access; bounded bulk operations and review of affected devices |
| v0.8 | Metrics history, scheduled tasks, document adapters, file rollback, macOS Agent | Retention and storage quotas, native tests, bounded document parsing |
| v0.9 | Cross-platform compatibility, performance, security and dependency review | Published test environment and measured results; ChatGPT/Claude and other actual supported clients verified individually |
| v1.0 | Signed Agent releases, GHCR digest-pinned server image, Hong Kong deployment and migration | Review and CI on main; backup/restore verification; real-client and device smoke tests; no changes to unrelated services |

## Decisions and constraints

- Preserve the existing PR #1 work and migrate the current schema incrementally. Modular monolith, not microservices. Node.js is build-time only for the future UI; no runtime Node dependency for Go Agents.
- Maintain an external self-hosted identity provider rather than implementing OAuth from scratch. Keycloak remains a lab candidate, not a selected production provider, until client compatibility and resource usage are verified. Default registration closed; invite/admin-managed onboarding initially.
- Use current MCP authorization requirements, explicit issuer and subject, audience, future expiration and least-privilege scopes. Provider must support secure client onboarding, S256 PKCE and exact redirects. See https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization and https://www.keycloak.org/securing-apps/mcp-authz-server.
- Device grants and local capability policy are independent of AI vendor. Default deny; separate file, terminal, Docker and administration privileges. No arbitrary commands or file mutations before approval and isolation gates.
- Approvals bind exact validated arguments, device generation, account, expiry and one-time request ID; audit before dispatch and record final/unknown outcome. Never silently replay mutations.
- Agent connects outbound over WSS, no exposed device inbound listener. Windows and Linux amd64/arm64 first; macOS later; CentOS 7 compatibility is test-gated.
- Deployment target remote-commander.hcsi.cc; existing PostgreSQL with dedicated DB and least-privilege role; private backend port; GHCR digest-pinned image. No production or DNS changes until release gates pass.
- No remote GUI capture/control, billing, Kubernetes, model proxy or default privileged execution in first release.
- Performance targets are hypotheses, not results: idle Agent <=30 MB memory and <1% CPU; control plane <=100 MB excluding database/identity provider; 1,000 connected devices target, benchmark on specified hardware.

See roadmap.md for existing implementation status, release-checklist.md for release blockers, and self-hosted-auth.md for identity-provider evaluation.
