# Agent runtime RPC

The new negotiated WebSocket subprotocol remote-commander.rpc.v1 delivers requests independently of heartbeat. Legacy agents still receive heartbeat acknowledgements only. Agents must explicitly opt in with AGENT_ENABLE_RUNTIME_INFO=true; no arbitrary commands or file access are enabled.

get_system_info is OAuth-only and requires a live device read grant matching the current credential generation. The server checks the current session and grant before enqueue and again before returning the result; request intent and final outcome are audited. The fixed runtime probe returns OS, architecture, Go logical CPU count and Go version, not hostnames, files, CPU utilization or memory/disk data. Calls have a 10-second wait bound and are not replayed on disconnect. Revocation during a read can prevent result release but cannot undo a probe already dispatched. Cancellation stops the server wait, not an already running probe. Full per-operation capability grants and atomic dispatch authorization are still pending for sensitive operations.

The PostgreSQL integration test starts a real loopback Agent and control plane, exercises the read path and verifies denied/revoked accounts. It invokes the same runtime handler used by MCP; real external OAuth client tests remain necessary.
