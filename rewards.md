# Mesh reward claims

`rewards.c` implements the released `rewards.zi` claim API. The
`async_client.zi` challenge, login and bearer stages run in `account_request.c`,
which every bearer account request shares. `rewards.ts` provides the typed
bindings and adapts the explicit `Transport` callbacks.
`rewards-http.ts` supplies the HTTP host through `rewards(options, reward)`. The host advances the operation with `poll()` and
can stop an in-flight request with `cancel()`. Terminal results carry the
origin, account ID and client ID captured at creation.

| Original `mesh_client` API | Ziran API |
| --- | --- |
| `RewardNameValid` | `rewardNameValid` |
| `BuildRewardBody` | `buildRewardBody` |
| `ParseRewardClaim` | `parseRewardClaim` |
| `BeginRewardClaim`, `PollRewardClaim` | `startRewardClaim` |

A claim names only the reward; the body is the canonical
`{"reward":"<name>"}`. Reward names allow 1..64 letters, digits, `.`, `_`,
`:` or `-`, so injection attempts and spaced names fail with `undefined` and
`startRewardClaim` reports code 3 before any byte is sent.

`parseRewardClaim` mirrors the original parser exactly: it checks the JSON
object fields, requires integer `units` above zero and a non-negative
`balance`, and detects `"credited":true` or `"credited":false` as literal
substrings exactly like the original `TextFind` search. An answer without
those bytes, an error object or non-JSON input returns `undefined`. A ready
result always carries a claim; when a 200 answer cannot be parsed the claim is
zeroed (`units` 0, `balance` 0, `credited` false), matching the original
`PollRewardClaim` behavior. `units` and `balance` are Dew in integer
millionths.

Operations require a `BoundSession` whose origin, account and client match
the supplied identity; mismatches report code 2. The bearer gate follows the
original `TokenValid` step: any non-empty token whose local expiry is ahead
sends the single `POST /api/v1/rewards` directly with `X-Mesh-User`,
`X-Mesh-Client`, `Authorization: Bearer` and `Accept: application/json`.
An expired or cleared session runs the original challenge, `prepareLogin`
and login lifetime with the injected signer before retrying. An HTTP 401
clears the session, logs in once and retries; a second 401 reports code 7.
Result numbers are preserved: 0 ok, 1 invalid origin, 2 identity or scope
mismatch, 3 payload, 4 challenge failure, 5 signing failure, 6 request
failure (also cancellation), 7 authentication rejection and 8 two-factor
required.

Each request uses a 15-second timeout by default; the caller can set 1..120000
milliseconds. The answer bound follows the original `PendingReward.answer`
buffer: 1,023 UTF-8 bytes by default, and `maxBytes` accepts 1..5,242,880.
Cancellation returns the explicit `cancelled` state with code 6 after
releasing the outstanding transport request.
