# Self-hosted authorization provider evaluation

Prefer a maintained open-source authorization server over a handwritten OAuth server. Candidate: Keycloak with its MCP-specific configuration guide (https://www.keycloak.org/securing-apps/mcp-authz-server). This is a proposed deployment architecture, not an installed or validated provider. Ory Hydra OSS is another candidate but its current official MCP OSS guide documents missing resource indicator support; do not assume enterprise features are free.

Plan: run a pinned supported Keycloak image using a separate PostgreSQL database and a dedicated DB user. Keep its management endpoint private. The public issuer can use a separate path or hostname after the owner approves routing. Disable public account registration, configure MFA, and register only intended AI clients or enforce trusted CIMD client policies with exact redirect URIs and resource allowlist. Never expose anonymous unrestricted client registration. Verify S256 PKCE, consent, refresh rotation/revocation and logout.

Remote Commander keeps the existing resource server contract: exact audience https://remote-commander.hcsi.cc/mcp, devices:read scope, stable sub, active token introspection via TLS with a dedicated confidential client. Keycloak versions with introspection audience checking need that client included in aud as well; do not weaken the Remote Commander resource check. Verify exact issuer and discovery metadata, token audience, subject, scope, and denied cases. Actual configuration and compatibility tests with ChatGPT/Claude are required before any public deployment.

Admin API still uses a separate administrator token. Migrating the admin UI to user sessions with RBAC, CSRF protection, MFA and named audit actors is pending.

Keycloak's official MCP guide currently labels RFC 8707 resource indicators experimental. Treat this as a compatibility gate, not a confirmed production capability. Validate against a pinned version and real clients before enabling public access.
