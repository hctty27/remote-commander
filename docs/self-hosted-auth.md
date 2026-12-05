# Self-hosted authorization provider evaluation

Prefer a maintained open-source authorization server over a handwritten OAuth server. Candidate: Keycloak with its MCP-specific configuration guide (https://www.keycloak.org/securing-apps/mcp-authz-server). This is a proposed deployment architecture, not an installed or validated provider. Ory Hydra OSS is another candidate but its current official MCP OSS guide documents missing resource indicator support; do not assume enterprise features are free.

Plan: run a pinned supported Keycloak image using a separate PostgreSQL database and a dedicated DB user. Keep its management endpoint private. The public issuer can use a separate path or hostname after the owner approves routing. Disable public account registration, configure MFA, and register only intended AI clients or enforce trusted CIMD client policies with exact redirect URIs and resource allowlist. Never expose anonymous unrestricted client registration. Verify S256 PKCE, consent, refresh rotation/revocation and logout.

Remote Commander keeps the existing resource server contract: exact audience https://remote-commander.hcsi.cc/mcp, devices:read scope, stable sub, active token introspection via TLS with a dedicated confidential client. Keycloak versions with introspection audience checking need that client included in aud as well; do not weaken the Remote Commander resource check. Verify exact issuer and discovery metadata, token audience, subject, scope, and denied cases. Actual configuration and compatibility tests with ChatGPT/Claude are required before any public deployment.

Production Admin API uses separate OAuth audience /admin, admin:manage scope and explicit administrator subjects. Named audit actors are recorded. Interactive admin sessions, MFA configuration and real provider verification remain pending.

Keycloak's official MCP guide currently labels RFC 8707 resource indicators experimental. Treat this as a compatibility gate, not a confirmed production capability. Validate against a pinned version and real clients before enabling public access.

## ChatGPT compatibility gate (2026-12-04)

The official Keycloak MCP guide explicitly documents that Keycloak rejects ChatGPT's Client ID Metadata Document because it does not support ChatGPT's metadata authentication-method format. MCP conformance for 2025-06-18 and later is experimental. Keycloak is a lab candidate only; do not select it as a universal provider until ChatGPT, Claude and other intended clients pass real authorization tests. Do not relax audience, issuer, subject, scope or redirect checks as a workaround. Evaluate supported pre-registration and alternative self-hosted issuers.

A standalone loopback-only Keycloak laboratory is provided in deploy/auth-lab/. This is not production deployment or a working MCP login configuration. It must not be exposed through the public reverse proxy.

## OAuth discovery preflight

Use the operator-only CLI before configuring any trusted provider:

    go run ./cmd/authcheck -issuer https://auth.example/realms/rc -introspection https://auth.example/realms/rc/protocol/openid-connect/token/introspect

Alternatively set OAUTH_ISSUER and OAUTH_INTROSPECTION_URL. No client secrets or access tokens are required. The command checks RFC 8414 and OIDC discovery locations, exact issuer and configured introspection endpoint, HTTPS endpoint URLs, explicit S256 and authorization-code support, and advertised introspection authentication. It reports client onboarding and refresh metadata warnings. Only a 404 permits trying another discovery location; redirects and malformed metadata fail closed. Only run against an operator-trusted issuer, not untrusted user-supplied URLs. No endpoint from metadata is contacted automatically.

A successful result does not certify the provider or implement login: actual resource binding, claims, client registration, redirect validation, PKCE enforcement, consent and refresh/revocation still require end-to-end tests. Keycloak's documented ChatGPT CIMD incompatibility remains a production blocker. Do not add a metadata normalization workaround that relaxes security.

References: https://www.rfc-editor.org/rfc/rfc8414.html and https://www.keycloak.org/securing-apps/mcp-authz-server.

## Pre-registered ChatGPT client and token probe (2026-12-04)

OpenAI documents three client registration choices: CIMD, DCR, and pre-registered clients. Keycloak's documented CIMD incompatibility does not establish that all three modes fail. First evaluate a dedicated pre-registered client in the isolated lab, using the exact redirect URI shown by the ChatGPT connection setup. Use authorization code + S256 PKCE, consent, no wildcard redirect URIs, no password grant, and a distinct introspection client. Keep public registration and unrestricted DCR disabled. Do not assume that pre-registration fixes resource indicators or that a particular ChatGPT account exposes the required configuration.

Configure the resource identifier as the exact MCP URL and ensure the provider binds the access token audience to it; verify the token using the resource server contract. Do not share an admin audience with MCP. The identity provider manages credentials; Remote Commander grants device permissions by issuer and subject.

After obtaining a test access token via a real client login, use the operator-only authcheck command with -token-stdin, -resource and -scope. It reads the access token from stdin (not argv), and uses OAUTH_INTROSPECTION_CLIENT_ID and OAUTH_INTROSPECTION_CLIENT_SECRET from the local environment. Supply only an isolated test token to a trusted, explicitly configured introspection endpoint. The discovery check must pass first; redirects are forbidden and the output contains boolean validation results, not token, secret, subject or raw response. Verify invalid audience, expired/revoked token, wrong scope and separate admin audience too. A valid token probe is not an end-to-end PKCE, refresh, consent or browser login test.

OpenAI reference: https://developers.openai.com/plugins/build/auth
Keycloak reference: https://www.keycloak.org/securing-apps/mcp-authz-server
