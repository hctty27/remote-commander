# HTTP API

All production endpoints must be served over HTTPS/WSS.

- ` + bt + `GET /admin` + bt + `: minimal admin page for generating pairing QR codes. The admin token is entered in the browser and held only in page memory.
- ` + bt + `GET /pair#token=...` + bt + `: QR destination page. The fragment is not sent to the server; browser JavaScript reads it locally.

## Admin: create a pairing token

~~~http
POST /api/pairings
Authorization: Bearer <ADMIN_API_TOKEN>
~~~

Returns HTTP 201:

~~~json
{
  "pairing_token": "<one-time-token>",
  "pairing_url": "https://remote-commander.hcsi.cc/pair#token=<one-time-token>",
  "expires_at": "2026-12-04T12:00:00Z"
}
~~~

The raw token is returned once. The response also contains ` + bt + `qr_png_data_url` + bt + ` for the browser UI. The URL fragment prevents browsers from sending the token in the HTTP request. The built-in `/admin` page creates the QR code; `/pair` reads the fragment locally and displays copyable setup instructions.

## Agent: redeem pairing token

~~~http
POST /api/agent/pair
Content-Type: application/json
~~~

~~~json
{
  "pairing_token": "<one-time-token>",
  "device_id": "work-win",
  "device_name": "Work Windows",
  "os": "windows",
  "architecture": "amd64",
  "agent_version": "0.2.0-dev"
}
~~~

Returns HTTP 201 with a unique `device_token`. The Agent must persist it immediately; it is never returned again. A pairing token cannot be redeemed twice.

## Agent: connect

~~~http
GET /agent/connect
Authorization: Bearer <DEVICE_TOKEN>
Upgrade: websocket
~~~

The server identifies the device from the credential hash. No device metadata or credential is placed in the URL.

## Admin: revoke a device

~~~http
POST /api/devices/work-win/revoke
Authorization: Bearer <ADMIN_API_TOKEN>
~~~

Returns HTTP 200 when the device credential has been revoked. An active Agent connection is closed on its next heartbeat.

## MCP

~~~http
POST /mcp
Authorization: Bearer <MCP_ACCESS_TOKEN>
~~~

Current read-only tools:

- `list_devices`
- `get_device_status`

MCP bearer authentication is temporary. OAuth 2.1 discovery, authorization and scoped access are not implemented yet.
