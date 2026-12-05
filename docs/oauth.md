# OAuth integration

The MCP gateway is an OAuth resource server. Token issuance belongs to a separate trusted authorization server, which may be independently self-hosted. No additional service has been deployed.

Standards: MCP 2026-07-28 authorization, RFC 9728 (protected resource metadata), RFC 7662 (introspection), RFC 8707 (resource indicators), RFC 9700 (security BCP).

Configure all OAUTH_* settings in .env.example. The issuer and introspection endpoints must be HTTPS. The configured issuer must authenticate users and issue audience-bound tokens with stable subjects. Device grants are enforced by Remote Commander. The MCP resource is the public origin plus /mcp. The introspection response must report active=true, matching aud, stable sub, and devices:read scope. Exact iss and a future exp are mandatory under Remote Commander policy, even though RFC 7662 permits introspection implementations to omit these claims. If nbf is present, it must not be in the future. The provider must supply these claims; do not relax the policy to accommodate an incompatible provider. Introspection errors fail closed. Static MCP authentication is not accepted in OAuth mode. The admin API remains separately authenticated.

Before production:
- Choose and configure a self-hosted authorization server or implement a separate embedded authorization server using a mature library.
- Verify exact redirect URI registration, S256 PKCE, consent, account access restrictions, refresh token rotation and revocation.
- Test real ChatGPT, Claude and other remote MCP clients.
- Complete per-operation grants and audit logging before adding remote execution; devices:read is restricted to explicit account/device grants.
- Add rate limits, audit logs, integration tests, and disable temporary static auth for public deployment.
- Do not add remote command or arbitrary file tools until local execution policy, approval and isolation are implemented.

Production configuration rejects static MCP authentication. Until a trusted authorization server is configured and real clients are tested, keep deployments private and use development mode only for local tests. Browser MCP requests with an Origin header must match PUBLIC_BASE_URL exactly; native clients without Origin are supported.

## Account-scoped device read grants

OAuth introspection must return a nonempty stable subject (sub). Authorization uses the configured issuer and exact subject; no email/name matching. Accounts without grants see no devices. Grant or revoke via the administrator-only PUT or DELETE /api/access-grants using JSON with subject and device_id; return 204 on success. Grant is read-only and bound to the current device credential generation. Revoked/re-paired devices require fresh grants. Admin token is distinct from MCP tokens. Static local development MCP authentication remains unrestricted for testing. Native OAuth login and account UI are not yet implemented.

Production administrators are now configured via ADMIN_OAUTH_SUBJECTS and separate /admin audience with admin:manage scope; ADMIN_API_TOKEN must be empty. See docs/admin-auth.md. Shared admin tokens are available only in development. Interactive provider login and real client validation are still pending.
