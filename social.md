# Mesh social requests

`social.c` implements the released `social.zi` friend and alias APIs and the
`async_client.zi` challenge, login and bearer stages. The typed `social.ts`
interface accepts an explicit `Transport`. `social-http.ts` supplies it through
`social(options, request)`. The host advances the operation with `poll()` and
can stop an in-flight request with `cancel()`. Terminal results carry the
origin, account ID and client ID captured at creation, so an account switch
cannot apply an older operation's result.

| Original `mesh_client` API | Ziran API |
| --- | --- |
| `NormalizeFriendTarget` | `normalizeFriendTarget` |
| `BuildFriendRequestBody` | `buildFriendRequestBody` |
| `BuildFriendStatsPath` | `buildFriendStatsPath` |
| `BuildFriendActionPath` | `buildFriendActionPath` |
| `BuildFriendPath` | `buildFriendPath` |
| `BuildAliasBody` | `buildAliasBody` |
| `SendFriendRequest` | `startSocial` with `send-friend-request` |
| `FriendAction` | `startSocial` with `friend-action` |
| `RemoveFriend` | `startSocial` with `remove-friend` |
| `FriendRequests` | `startSocial` with `friend-requests` |
| `Friends` | `startSocial` with `friends` |
| `FriendStats` | `startSocial` with `friend-stats` |
| `RegisterAlias` | `startSocial` with `register-alias` |

Builder functions are pure and refuse invalid input with `undefined` before
any byte is sent; `startSocial` then reports code 3. Friend targets normalize
exactly like the original: surrounding spaces trimmed, one optional `@`, then
either a 64-hex account ID (the `@` is dropped) or a 1..32 byte alias of
lower-case letters, digits and `_`. Action paths accept only 1..128 bytes of
`A-Za-z0-9_-`, so traversal strings fail. Stats paths percent-encode with
upper-case hex digits and stay within 768 bytes. Alias bodies use the
original JSON writer: quote and backslash escapes, the five short control
escapes and upper-case `\u00XX` for other control bytes; aliases allow 1..64
UTF-8 bytes.

Operations require a `BoundSession` whose origin, account and client match
the supplied identity; mismatches report code 2. The bearer gate follows the
original `TokenValid` step: any non-empty token whose local expiry is ahead
sends the request directly. Bearer requests carry `X-Mesh-User`,
`X-Mesh-Client`, `Authorization: Bearer` and `Accept: application/json`;
`Content-Type` appears only when the body is non-empty. An expired or cleared
session runs the original challenge, `prepareLogin` and login lifetime with
the injected signer before retrying. An HTTP 401 clears the session, logs in
once and retries; a second 401 reports code 7. Result numbers are preserved:
0 ok, 1 invalid origin, 2 identity or scope mismatch, 3 payload, 4 challenge
failure, 5 signing failure, 6 request failure (also cancellation), 7
authentication rejection and 8 two-factor required.

Each request uses a 15-second timeout by default; the caller can set 1..120000
milliseconds. Bearer and challenge responses are bounded to 4,095 UTF-8 bytes
by default, login responses to 8,191, and `maxBytes` accepts 1..5,242,880.
Cancellation returns the explicit `cancelled` state with code 6 after
releasing the outstanding transport request.
