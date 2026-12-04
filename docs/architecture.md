# Architecture

## Components

- **Control plane:** Go HTTP service on the Hong Kong host. It exposes the MCP endpoint and accepts outbound Agent connections.
- **Agent:** Go process running on each managed Windows/Linux machine. The Agent initiates a TLS WebSocket connection to the control plane.
- **MCP gateway:** Uses the official Go MCP SDK and Streamable HTTP transport.
- **Device registry:** Tracks active Agent sessions. The first milestone keeps this registry in memory; PostgreSQL persistence is a follow-up milestone.

## Network flows

1. MCP clients call `POST /mcp` over HTTPS with a bearer token.
2. Agents connect to `/agent/connect` over WSS using an Authorization header.
3. The control plane validates the Agent bootstrap credential and registers device metadata.
4. Agents send heartbeat messages at a configurable interval.
5. MCP tools expose read-only device inventory and status.

No inbound port is required on managed devices. The control plane does not initiate arbitrary connections to them.

## Trust boundaries

- The control plane is the routing and policy enforcement point.
- Agent credentials must not be placed in query parameters or logs.
- Device IDs are explicit routing identifiers and are validated before registration.
- A replaced Agent session invalidates heartbeats and disconnects from the previous session.
- The first milestone intentionally does not expose remote command execution, arbitrary file access, or process control.

## Planned production security

Before enabling write-capable tools:

1. Replace the shared bootstrap token with one-time device pairing and per-device credentials.
2. Add OAuth 2.1 authorization for MCP clients and protected-resource metadata discovery.
3. Add persistent user/device/credential storage and revocation.
4. Add per-device capability grants and path/command policy.
5. Add approval workflows for sensitive actions.
6. Add append-only audit records for tool requests and Agent execution results.
7. Add resource limits, request deadlines, cancellation propagation, and output truncation.
8. Run Agents as unprivileged OS accounts and isolate high-risk operations.

## MCP protocol

The project uses the official Go SDK. Streamable HTTP is configured statelessly so it can negotiate the 2026-07-28 MCP protocol revision. Compatibility with earlier supported protocol revisions is delegated to the SDK.

## Domain

The canonical public origin is `https://remote-commander.hcsi.cc`. The application itself does not manage DNS or TLS; deployment will connect this origin to the Hong Kong reverse proxy after the GitHub development and test stages are complete.
