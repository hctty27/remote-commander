# Remote Commander

自建 Desktop Commander Remote 替代服务。通过自托管控制中心连接 Windows/Linux 设备，并通过 MCP 向 AI 客户端提供受控的远程能力。

- **GitHub:** https://github.com/hctty27/remote-commander
- **Public URL:** https://remote-commander.hcsi.cc
- **MCP endpoint:** https://remote-commander.hcsi.cc/mcp
- **Control plane / Agent:** Go
- **Database:** PostgreSQL
- **MCP transport:** Streamable HTTP
- **Agent transport:** WebSocket over TLS (WSS)

> 当前为开发版本。已具备 PostgreSQL 设备持久化、限时一次性配对、每设备独立凭据和只读设备 MCP 工具。OAuth 2.1、管理 Web UI、远程文件和终端能力仍在开发中。不要将未完成的开发版本直接暴露到公网供第三方使用。

## Current capabilities

- PostgreSQL migrations and persistent device inventory.
- Admin-protected one-time pairing token creation.
- One-time device pairing; only a SHA-256 hash of the pairing token is stored.
- Per-device random bearer credentials; only credential hashes are stored.
- Device credential revocation.
- Agent credential persistence in the current OS user's config directory.
- WSS Agent heartbeat, reconnect and server-side session replacement.
- Read-only MCP tools: `list_devices` and `get_device_status`.
- GitHub Actions unit, race, PostgreSQL integration, vet and build checks.

## Repository layout

~~~text
cmd/
  server/                  # Control plane
  agent/                   # Device Agent
internal/
  agent/                   # Pairing, local credentials and heartbeat client
  config/                  # Environment config and validation
  device/                  # Device registry and repository contract
  protocol/                # Agent message protocol
  server/                  # HTTP, pairing API, MCP and Agent WebSocket
  store/                   # PostgreSQL repository and SQL migrations
docs/
  architecture.md
  api.md
  roadmap.md
deploy/
  docker-compose.yml
.github/workflows/
  ci.yml
~~~

## Configuration

Copy `.env.example` to `.env` and set:

- `DATABASE_URL`: an existing PostgreSQL database. The application does not create a database container.
- `MCP_ACCESS_TOKEN`: temporary static MCP bearer token for local development only. Production requires the OAuth resource-server configuration.
- `ADMIN_API_TOKEN`: admin API bearer token used to create pairing codes and revoke devices.
- `PUBLIC_BASE_URL`: canonical HTTPS origin in production.

Both tokens must be independently generated, random values with at least 32 characters. Never reuse the same value for MCP and admin access.

PostgreSQL migrations run automatically at server startup. On startup, all previously connected devices are marked offline; Agents then reconnect and refresh their heartbeat.

## Local development

Requirements: Go 1.27.4 and a reachable PostgreSQL database.

~~~bash
cp .env.example .env
# Edit .env with your PostgreSQL URL and two independent random secrets.
set -a && source .env && set +a

go mod tidy
go test -race ./...
go vet ./...
go run ./cmd/server
~~~

The control plane listens on `:8080` by default.

## Pair a device

Open `https://remote-commander.hcsi.cc/admin` (or `/admin` on localhost), enter `ADMIN_API_TOKEN` and generate a QR code. Scan it with the device you want to pair; the QR opens the `/pair` instructions page. The page reveals the one-time token locally from the URL fragment and provides a copyable PowerShell command.

Alternatively, request a short-lived pairing token directly using the admin API:

~~~bash
curl -X POST http://localhost:8080/api/pairings \
  -H "Authorization: Bearer $ADMIN_API_TOKEN"
~~~

The response contains a one-time `pairing_token`, a `pairing_url`, and its expiry. The raw pairing token is returned only once. The pairing URL places the token in the URL fragment so it is not sent in HTTP requests or ordinary reverse-proxy access logs.

Then, on the target device, set the pairing environment variables and run the Agent:

~~~bash
SERVER_URL=https://remote-commander.hcsi.cc \
DEVICE_ID=work-win \
DEVICE_NAME="Work Windows" \
PAIRING_TOKEN="<one-time-pairing-token>" \
go run ./cmd/agent
~~~

For PowerShell:

~~~powershell
$env:SERVER_URL = "https://remote-commander.hcsi.cc"
$env:DEVICE_ID = "work-win"
$env:DEVICE_NAME = "Work Windows"
$env:PAIRING_TOKEN = "<one-time-pairing-token>"
go run ./cmd/agent
~~~

The Agent exchanges the pairing token for a unique device credential and saves it under the current user's OS config directory (`RemoteCommander/agent.json`). The credential file is created with owner-only permissions on Unix-like systems. On Windows it is stored under the current user's application data directory and inherits that directory's ACL.

After pairing, restart the Agent without `PAIRING_TOKEN`; it loads the saved credential automatically. `AGENT_TOKEN` may be supplied for controlled service deployments, but a unique credential per device is required.

Pairing requires HTTPS except for localhost development. The device credential is never sent in a URL query string.

## HTTP API

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| GET | `/admin` | Public page; admin token required for actions | Generate pairing QR codes |
| GET | `/pair` | Public | Display token from URL fragment and setup instructions |
| GET | `/healthz` | Public | Liveness |
| GET | `/readyz` | Public | Persistence readiness |
| POST | `/api/pairings` | Admin bearer | Create a one-time pairing token |
| POST | `/api/agent/pair` | Pairing token in JSON body | Redeem token and issue device credential |
| POST | `/api/devices/{device_id}/revoke` | Admin bearer | Revoke a device credential |
| GET | `/agent/connect` | Per-device bearer | Agent WSS connection |
| PUT / DELETE | `/api/access-grants` | Admin bearer | Grant or revoke account read access |
| POST | `/mcp` | OAuth bearer (static token only in development) | MCP Streamable HTTP |

## Docker

The Compose file deploys only the control plane and expects an existing PostgreSQL service. Put the database URL and secrets in `.env`, then:

~~~bash
docker compose -f deploy/docker-compose.yml up -d --build
~~~

The application binds to `127.0.0.1:8080` on the host. Terminate TLS at the existing reverse proxy and route `remote-commander.hcsi.cc` to that local port. Do not expose the plain HTTP port directly to the Internet.

## Security boundaries and remaining work

- Pairing codes are random, time-limited, single-use and stored as SHA-256 hashes.
- Device credentials are random, unique per device, stored as hashes and revocable.
- MCP and admin credentials are separate. Static MCP bearer auth is development-only; the external OAuth resource-server integration supports resource metadata and account grants, but token issuance remains external.
- Agent requests are authenticated before a WebSocket session is accepted.
- The Agent currently accepts heartbeat messages only. There is no remote Shell, process execution, arbitrary file access or file write capability yet.
- Remote execution must not be enabled before per-user/device authorization, explicit approval, audit records, cancellation, resource limits and execution isolation are implemented.
- The project is developed and tested on GitHub first. Server deployment and DNS changes are intentionally separate steps.

## Development principles

1. Complete development, tests and release automation on GitHub before deployment.
2. The control plane routes and authorizes; the Agent performs local operations.
3. Default to least privilege and explicit device IDs.
4. Never silently switch the target device.
5. Do not modify other existing projects or services.

## OAuth integration (development)

Optional resource-server mode is available using a trusted external or independently self-hosted OAuth authorization server with RFC 7662 introspection. Set all four `OAUTH_*` variables in `.env.example`. The MCP endpoint advertises RFC 9728 metadata, requires audience `https://remote-commander.hcsi.cc/mcp` (or the configured public origin plus `/mcp`) and scope `devices:read`. Static MCP bearer authentication is disabled in this mode. The issuer must enforce client registration, PKCE, consent, access-token issuance and account restrictions; only grant the scope to authorized administrators. Scope holders can read only explicitly granted devices; a nonempty stable subject is required. The built-in authorization server and account management UI are not implemented yet. See `docs/oauth.md`.

The `/admin` page now supports refreshing device inventory and explicit credential revocation using the separate admin API token.

## Agent build and release

CI runs Linux race/PostgreSQL checks and native Windows Agent tests before building Linux/Windows amd64 and arm64 binaries. Download the remote-commander-agents artifact from a successful workflow and verify SHA256SUMS. These are unsigned development artifacts with native Windows service support, not installers. The tag workflow publishes an official GitHub release only when a v-prefixed tag points to a commit reachable from main and all CI checks pass. No deployment is triggered. APP_ENV=production requires configured OAuth; static MCP tokens are development-only. A real authorization server, explicit device grants, and live compatibility tests remain prerequisites for public use.

Account-scoped OAuth read access now defaults to deny and requires explicit per-device grants via /api/access-grants. See docs/oauth.md. For background Agent setup and the native Windows SCM/systemd unit, see docs/agent-service.md. No service is automatically installed.

## Audit foundation

PostgreSQL records successful pairing creation, device pairing/revocation, and account grant/revoke in the same SQL statement or transaction as the mutation. MCP device reads record outcome and account identity when persistent audit is configured. Admin-only GET /api/audit supports limit (1–200) and before (event ID cursor). No tokens, credential hashes or tool contents are included. Admin actions currently identify the shared admin role rather than a named person. This is application-level append-only storage, not tamper-proof logging; database-owner privileges and retention need production hardening. See docs/self-hosted-auth.md for the proposed self-hosted OAuth provider.

The development admin page includes explicit account read-grant/revoke forms and paginated audit browsing. The internal approval state model binds an exact operation to account, device generation and arguments with an expiry and single-use consumption. It is not wired to remote execution; durable approvals and named reviewers are still required. See docs/approval.md.

## Release gates

The CI workflow now builds and smoke-tests the control-plane container using an isolated PostgreSQL container. Tagged main commits publish versioned agent artifacts and GHCR server images after checks pass. The release overlay requires an explicitly pinned image. See docs/release-checklist.md for remaining production gates. No automatic server deployment occurs.

## Production administrator identity

Production now requires ADMIN_OAUTH_SUBJECTS and rejects a shared ADMIN_API_TOKEN. Admin access tokens require a separate /admin audience and admin:manage scope. See docs/admin-auth.md. The page still requires a manually obtained token; provider setup and interactive login remain pending. Review metadata is available through an independently authorized reviewer token; decision and execution are not enabled.
