# Mesh record requests

`records.c` implements the original Mesh record-request operation. One signed
`POST /api/v1/sync` transaction uses the bearer session from a completed
login and advances through explicit polls with cancellation. `records.ts`
provides the typed binding and adapts transport callbacks for Entity and Habits.
The protocol has no per-record signatures: the bearer token authenticates the
request, the account key signs the device registration and the sync
transaction, and the registered device key co-signs the transaction. Request
and response payloads, record limits and cursor paging stay app-owned; the
application sends one operation per request and starts a new one for the next
page, like Entity's record rounds.

The module is pure: no UI, storage, clock, randomness, login or network of its
own. It takes the injected transport shape of `login.ts`, the account signer,
the device signer, an integer Unix-seconds clock and a random callback that
returns 64 hex digits (`undefined` on failure). Importing `records-http.ts`
binds the HTTP module instead of a caller transport:

```ts
import {records} from "../../modules/mesh/records-http";

const operation = records({origin, account, appId, session, device, sign, now, random, body, registered});
// Poll on application ticks while state is "pending". Cancel when navigating
// away or switching accounts. The application owns payload building, record
// limits, cursor state and response merging.
const result = operation.poll();
```

`origin`, `account` and `appId` name the intended sync scope. The operation
refuses to start unless the supplied session belongs to that origin, account
and client, and `sessionValid` accepts it at the sampled clock. An expired,
rolled-back or foreign session never sends bytes; perform an explicit login
and start a new operation. No session renewal is hidden here.

The operation snapshots the scope, device identity, bearer session and
registration hint before its first byte: later mutations of the caller's
options objects cannot change what an in-flight operation sends, and a token
or key rotated into the supplied objects is not adopted mid-operation. Every
send — the first registration or sync, a replay resend and a re-registration —
re-reads the clock and re-checks `sessionValid` against that snapshot, so a
session that expires while a request is in flight ends the operation with
result 7 before any followup bytes leave. Signer references (account and
device) are released on every terminal path: ready, error and cancelled.

When the supplied `registered` hint does not match the current scope and its
remaining lifetime at the start clock, the operation first registers the
device with the signed `POST /api/v1/account/devices` body
(`mesh-device-registration-v1`). A valid hint skips straight to the sync
request. Successful requests return a fresh hint (`expiresAt` one hour ahead
of the clock read at completion) for the application to persist; a hint never
replaces server-side checks.

Each sync request carries the original bearer headers (`X-Mesh-User`,
`X-Mesh-Client`, `Authorization: Bearer`, `Accept`, `Content-Type`) plus
`X-Mesh-Tx`: the canonical `mesh-tx-v1` transaction JSON with a fresh 64-hex
transaction id and nonce, the SHA-256 body digest, a 300-second expiry from
server-adjusted time and two independent ML-DSA-44 signatures. Each 2,420-byte
signature uses 3,228 characters of padded Base64URL. The raw JSON header fits
within 8 KiB. Registration still uses a hex account signature and now includes
the 2,624-character hex device public key. Registration replies allow 4,096
bytes. Sync replies allow 5 MiB with a 30-second timeout. The caller can lower
the sync reply budget with `maxBytes` (1 to 5,242,880 whole bytes).

Errors preserve the Mesh client result numbers: 1 invalid origin, 2 invalid
identity or foreign session, 3 invalid payload, 5 signing or randomness
failure, 6 request failure, 7 authentication rejection. A rejected bearer
(401) is terminal: the original client renewed its session transparently,
while this module keeps login explicit, so the application logs in and starts
a new operation. Two original recoveries remain explicit protocol steps, not
retries of a failed transport: a 409 `signed transaction replay` answer is
recovered at most twice with a freshly signed transaction, and a 401
`device key not registered` answer re-registers the device once when the
operation had skipped registration through a cached hint. Other transport
failures end the operation with their original HTTP-module error. Successful
requests correspond to result 0 and report the response body with the scope
snapshot; nothing is applied to application state implicitly.

