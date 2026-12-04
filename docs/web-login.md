# Optional Web account login (development)

Web login is disabled by default. Configure all WEB_OAUTH_* values, the existing trusted OAuth issuer/introspection configuration, HTTPS PUBLIC_BASE_URL, and a distinct confidential client registered with exactly PUBLIC_BASE_URL/auth/callback. The provider must support authorization code + S256 PKCE and issue an access token bound to PUBLIC_BASE_URL/web with web:login scope and stable sub, exact iss and exp. Credentials and registration remain managed by the provider. Public registration is not implemented here.

GET /login shows a sign-in form; POST /login requires the exact public Origin and redirects to the provider. GET /auth/callback consumes a single-use state bound to a five-minute HttpOnly Secure cookie and exchanges the code server-side. GET /api/session returns only account identity and expiry, re-introspecting the server-side token on each request. POST /logout requires exact Origin and clears the local session (not provider-wide logout). No tokens enter browser storage or API results. Sessions are bounded in memory, expire at the earlier of token expiry or 30 minutes, and are lost on restart; no refresh or persisted session yet.

This account session deliberately does not authorize admin APIs, MCP, device operations or approval decisions. Existing explicit bearer authorization remains unchanged. Real provider validation, distributed/rate-limit controls, account onboarding, UI and provider logout remain release gates. Use separate web and MCP audiences and clients. Do not allow public access before tests and review.

References: RFC 9700 (https://www.rfc-editor.org/rfc/rfc9700.html), RFC 10017 (https://www.rfc-editor.org/rfc/rfc10017.html).
