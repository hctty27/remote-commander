# OAuth integration

The MCP gateway is an OAuth resource server. Token issuance belongs to a separate trusted authorization server, which may be independently self-hosted. No additional service has been deployed.

Standards: MCP 2026-07-28 authorization, RFC 9728 (protected resource metadata), RFC 7662 (introspection), RFC 8707 (resource indicators), RFC 9700 (security BCP).

Configure all OAUTH_* settings in .env.example. The issuer and introspection endpoints must be HTTPS. The configured issuer is trusted to issue tokens only to authorized administrators. The MCP resource is the public origin plus /mcp. The introspection response must report active=true, matching aud, and devices:read scope. If iss, exp or nbf are present, they are checked. Introspection errors fail closed. Static MCP authentication is not accepted in OAuth mode. The admin API remains separately authenticated.

Before production:
- Choose and configure a self-hosted authorization server or implement a separate embedded authorization server using a mature library.
- Verify exact redirect URI registration, S256 PKCE, consent, account access restrictions, refresh token rotation and revocation.
- Test real ChatGPT, Claude and other remote MCP clients.
- Bind scopes and identity to individual account/device grants. Current devices:read grants all device inventory.
- Add rate limits, audit logs, integration tests, and disable temporary static auth for public deployment.
- Do not add remote command or arbitrary file tools until local execution policy, approval and isolation are implemented.

Production configuration rejects static MCP authentication. Until a trusted authorization server is configured and real clients are tested, keep deployments private and use development mode only for local tests. Browser MCP requests with an Origin header must match PUBLIC_BASE_URL exactly; native clients without Origin are supported.
