# Mesh remote events

`events.ts` ports the released `events.zi` remote-event API. There is no
`events-http.ts` adapter by design: WebSocket receive is a host callback, not
an HTTP request. The caller supplies `receive(url, token)` returning
`{ok, status, body}` and the module never opens sockets itself.

| Original `mesh_client` API | Tao API |
| --- | --- |
| `EventKind`, `RemoteEvent` | `EventKind`, `RemoteEvent` |
| `ReceiveEvent` | `ReceiveEvent` |
| `EventUrl` | `eventUrl` |
| `ParseRemoteEvent` | `parseRemoteEvent` |
| `WaitForEvent` | `waitForEvent` |

`eventUrl` derives the event endpoint from the validated node origin: it
strips a trailing slash, appends `/api/v1/sync/ws` and swaps the scheme to
`wss`, or `ws` for loopback origins. Public HTTP origins have no event URL.

`parseRemoteEvent` mirrors the original scanner: `sync_changed` and
`sync_ready` are recognized only when the raw `user_id_hash` text is 64
lower-case hex equal to the supplied account and `server_version` is a
non-negative number (fractional values truncate exactly like the original
number reader; a missing or negative version reports invalid with version 0).
Unknown types,
missing versions and non-JSON input report `invalid` while preserving any
parsed `server_version`. Field text accepts raw ASCII bytes 33..126 except
backslash, capped at 32 and 65 characters, exactly like the original reader.

`waitForEvent` follows the original two-attempt lifetime. It validates the
origin (code 1), then follows the original `EnsureSession` step through the
injected `login`: a `BoundSession` whose token is empty or locally expired
prompts exactly one fresh login, and a login error propagates its code. Each
attempt calls `receive` with the event URL and the current session token. A
200 receive parses the body; an unusable event reports code 3. A failed
receive with any other status reports code 6 without logging in. A 401
clears the session, logs in once and retries; a second 401 reports code 7.
The refreshed session is written back into the caller's `BoundSession`.

The host receive callback owns the response buffer contract from the
original: bodies up to 4,095 UTF-8 bytes. The module performs no retries,
reconnects or background work; one call performs at most two receives and at
most one login, and the application decides whether to wait again.
