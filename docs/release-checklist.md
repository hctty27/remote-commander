# Release and deployment gates

Do not expose the service publicly or install Agents on real hosts until the following gates are verified.

- Main branch CI: Linux race tests, real PostgreSQL integration, Windows native tests, cross-platform binaries and checksums, container build/smoke test.
- OAuth: configure a maintained self-hosted provider; verify exact issuer, audience, scopes, PKCE, token rotation/revocation, account consent and real ChatGPT/Claude client flows. Keycloak lab is not production validation.
- Admin: named OAuth admin API and audit are implemented; finish interactive admin login/session and CSRF protection; approval reviewers must see the exact operation. No write or shell tools should be registered until authorization, local isolation, approval and audit are bound to dispatch.
- Agent: validate actual Windows SCM and systemd lifecycle; local checksum-verified service registration helpers are available; signed installers, secure credential storage, update/rollback and weak-network tests are pending.
- Runtime read: explicitly enable only on intended Agent; verify live grants and generation checks. Runtime info includes optional aggregate metrics; only the optional bounded shared-directory name catalog is implemented; file contents, mutations and command capabilities remain disabled.
- Release: merge reviewed changes to main, create a semantic version tag, verify the agent checksums and GHCR image digest. The pipeline does not deploy automatically.
- Deploy: use separate PostgreSQL database/role, backup and migration rollback plan, private bound port and existing reverse proxy. Use the release compose overlay with an explicitly pinned REMOTE_COMMANDER_IMAGE. Verify configuration compatibility with installed Docker Compose before use. Do not modify unrelated services. No DNS or server changes occur in GitHub CI.

GHCR tags are not cryptographically immutable; use the verified image digest in production. Image publishing is AMD64 only until multiarch server image support is added. Release tags do not advance latest automatically.
