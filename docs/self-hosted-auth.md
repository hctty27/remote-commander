# Self-hosted authorization provider evaluation

Prefer a maintained open-source authorization server over a handwritten OAuth server. Candidate: Keycloak with its MCP-specific configuration guide (https://www.keycloak.org/securing-apps/mcp-authz-server). This is a proposed deployment architecture, not an installed or validated provider. Ory Hydra OSS is another candidate but its current official MCP OSS guide documents missing resource indicator support; do not assume enterprise features are free.

Plan: run a pinned supported Keycloak image using a separate PostgreSQL database and a dedicated DB user. Keep its management endpoint private. The public issuer can use a separate path or hostname after the owner approves routing. Disable public account registration, configure MFA, and register only intended AI clients or enforce trusted CIMD client policies with exact redirect URIs and resource allowlist. Never expose anonymous unrestricted client registration. Verify S256 PKCE, consent, refresh rotation/revocation and logout.

Remote Commander keeps the existing resource server contract: exact audience https://remote-commander.hcsi.cc/mcp, devices:read scope, stable sub, active token introspection via TLS with a dedicated confidential client. Keycloak versions with introspection audience checking need that client included in aud as well; do not weaken the Remote Commander resource check. Verify exact issuer and discovery metadata, token audience, subject, scope, and denied cases. Actual configuration and compatibility tests with ChatGPT/Claude are required before any public deployment.

Production Admin API uses separate OAuth audience /admin, admin:manage scope and explicit administrator subjects. Named audit actors are recorded. Interactive admin sessions, MFA configuration and real provider verification remain pending.

Keycloak's official MCP guide currently labels RFC 8707 resource indicators experimental. Treat this as a compatibility gate, not a confirmed production capability. Validate against a pinned version and real clients before enabling public access.

## ChatGPT compatibility gate (2026-12-04)

The official Keycloak MCP guide explicitly documents that Keycloak rejects ChatGPT's Client ID Metadata Document because it does not support ChatGPT's metadata authentication-method format. MCP conformance for 2025-06-18 and later is experimental. Keycloak is a lab candidate only; do not select it as a universal provider until ChatGPT, Claude and other intended clients pass real authorization tests. Do not relax audience, issuer, subject, scope or redirect checks as a workaround. Evaluate supported pre-registration and alternative self-hosted issuers.

A standalone loopback-only Keycloak laboratory is provided in deploy/auth-lab/. This is not production deployment or a working MCP login configuration. It must not be exposed through the public reverse proxy.
