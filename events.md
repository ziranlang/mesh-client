# Mesh remote events

`events.c` implements the released `events.zi` remote-event API. `events.ts`
provides the typed bindings. The caller supplies the WebSocket transport as
`receive(url, token)`, which returns `{ok, status, body}`.

| Original `mesh_client` API | Ziran API |
| --- | --- |
| `EventKind`, `RemoteEvent` | `EventKind`, `RemoteEvent` |
| `ReceiveEvent` | `ReceiveEvent` |
| `EventUrl` | `eventUrl` |
| `ParseRemoteEvent` | `parseRemoteEvent` |
| `WaitForEvent` | `waitForEvent` |

`eventUrl` validates the node origin, strips trailing slashes and appends
`/api/v1/sync/ws`. It converts HTTPS origins to `wss` and loopback HTTP origins
to `ws`.

`parseRemoteEvent` recognizes `sync_changed` and `sync_ready` when the raw
`user_id_hash` contains 64 hexadecimal characters that match the account
exactly. The parser truncates a non-negative fractional `server_version`.
Unknown types retain the parsed version. Missing or negative versions and
invalid JSON report `invalid` with version 0. The type field accepts up to
31 raw ASCII bytes in the range 33–126 and excludes backslashes.

`waitForEvent` reports code 1 for an invalid origin. An empty or expired
session prompts a fresh login. Each receive uses the event URL and current
session token. A successful 200 receive parses the body and reports code 3
if the event is invalid. A 401 clears the session, logs in and retries.
A second 401 reports code 7. Other receive failures report code 6. Login
errors retain their original codes. The refreshed session is written back
into the caller's `BoundSession`.

The receive callback handles bodies up to 4,095 UTF-8 bytes. One call makes
at most two receives. An expired session and a subsequent 401 can each
prompt a login. The application decides when to wait again.
