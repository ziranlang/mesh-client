# Mesh record requests

`records.c` implements the original Mesh record-request operation. One signed
`POST /api/v1/sync` transaction uses the bearer session from a completed
login and advances through explicit polls with cancellation. `records.ts`
provides the typed binding and adapts caller transport callbacks. It is a 1:1 port of the
wire behavior of the mesh client used by Entity and Habits
(`git.waozi.xyz/ziranlang/mesh-client`, pinned revision `490dd3045692...`:
`client.zi`, `async_client.zi`, `async_sync.zi`, `sync.zi`, `transaction.zi`).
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
binds the optional HTTP module instead of a caller transport:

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
server-adjusted time, the ML-DSA-44 account signature and the Ed25519 device
signature. Bodies pass through unchanged and responses stay bounded to the
original request budget (5 MiB, 30 s; device registration replies 2,047
bytes). The caller may lower the sync reply budget with `maxBytes`
(whole bytes from 1 to 5,242,880, default 5,242,880); it is validated as
payload before any byte is sent, and registration replies keep their
2,047-byte bound.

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

