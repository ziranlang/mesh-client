# Mesh client

This directory is the canonical checkout of the independent
[Mesh module repository](https://git.waozi.xyz/ziran/mesh), pinned by
Ziran as a Git submodule. It contains the client/protocol port; full
Mesh parity is still in progress. The existing Mesh server has its own
repository and is not replaced by this client code.

`signed_protocol.h` and `signed_protocol.c` provide the explicitly selected
`ZX_MESH_SIGNED_PROTOCOL_DAOCHI` request wire for existing SignedProtocolDaochi
consumers. Link the C99 source directly with the caller's providers; the package
includes both files. See [the wire contract](signed_protocol.md). This independent
byte serializer does not change the current Mesh login or transaction operations.

The module imports shared byte, text, JSON and cryptographic contracts from
neighboring SDK modules. Host HTTP, signing and Argon2id providers remain
explicit dependencies. Source imports and build paths are unchanged
by the repository boundary. Build consumers use the enclosing Ziran SDK.

This module implements the current Mesh challenge/login exchange. It
uses caller-selected accounts and caller-owned identity storage, with exchanges
advanced explicitly by the application.
Entity and other applications can use the same protocol without depending on
each other's screens or storage.

`origin.ts` validates node origins using Entity's existing contract: HTTPS, or
HTTP on loopback for local development, without credentials, paths or parameters.
`auth.ts` prepares the exact login JSON, hashes its UTF-8 bytes and asks the
caller to sign the canonical `mesh-sync-v1` message. It validates ML-DSA-44 public
key and signature encodings and emits the current `X-Mesh-*` headers. The signer
must belong to the supplied identity and return `undefined` on failure. This
protocol code does not generate or verify ML-DSA signatures.

`url.c` compiles the origin check and all four URL operations to portable ZX.
Native Mesh clients use the same origin rules from `origin.h`. The `url.ts`
entry exposes the original base URL and path composition
contract, which accepts HTTP on private IPv4 networks and permits paths in
the base. Authentication and account operations use the stricter
`nodeOrigin` policy. URL composition accepts the caller's route and should
only be used with routes chosen by the application.

`keys.ts` supplies account creation and the current `account-key-v1` plaintext
key-file codec. Account IDs are SHA-256 of the decoded public-key bytes. Reading
checks the ID, derives the public key from the private key and verifies a signed
proof before returning normalized keys. Unknown fields, duplicate fields and
older formats fail; the current file accepts LF or CRLF and an optional UTF-8
BOM. Writing emits the original five fields in their canonical order.

`password.ts` is the client for a node's password credential (capability
`account-password-v1`). A password is its exact UTF-8 bytes, 1-1024 of them, with
no trimming or character rules. The client derives Argon2id v1.3 (64 MiB, 3
passes, 1 lane, 32 bytes) over a 16-byte per-credential salt through the
caller's `ziran/argon2id` provider, and sends only
`SHA-256("mesh-account-password-v1\n" || derived)`. `startPasswordVerify` looks up
the salt, checks the password and returns a single-use grant. The grant lasts five
minutes and is bound to the origin, the account and the client ID. A grant
opens nothing: pass it as `passwordGrant` to `startLogin` together with the
account's key. `startPasswordEnroll` and `startPasswordChange` are signed like
login and accept the same 2FA codes. Retries reuse the caller's operation ID and
salt. `startLogout` revokes one bound session, and `startNodeCapabilities`
reports whether a node offers passwords. Names are a 64-hex public account ID or
a 4-32 character `[a-z0-9_]` alias, normalized like the node does.

`recovery.ts` extends that private device document with the current optional
`self_context` hex field. It preserves up to 127 UTF-8 bytes of recovery context,
including spaces and Unicode, and rejects controls, malformed Unicode, duplicate
fields and unknown fields. Device storage and sealed-backup plaintext use this
same codec so restoring an account retains its app recovery material. These
plaintext documents are internal storage; user-facing encrypted backups are owned by `waozi/entity`.

The codec accepts an explicit key provider; its type-only dependency does not
bind a signing service. The `../mldsa44/keys.ts` implements that provider
on native, Android and browser targets. `accountSigner` connects validated keys to the
login operation without selecting or persisting an identity.

`session.ts` parses the response, preserves known/unknown public-profile fields,
and calculates expiry with the existing 30-second margin. `sessionValid` checks
expiry against an integer Unix-seconds clock, including clock rollback. Invalid
or overflowing expiry calculations yield an immediately expired session.

`login.ts` accepts an explicit transport and returns one operation with `poll`
and `cancel`. `http.ts` binds that operation to the HTTP module:

```ts
import {login} from "../../modules/mesh/http";

const operation = login({origin, identity, sign, now});
// Poll on application ticks while state is "pending". Stop when ready,
// cancelled or error. Cancel when navigating away or switching accounts.
const result = operation.poll();
```

The operation snapshots the origin, account and client identity before sending
the challenge request. A ready result includes that scope with the session; it
does not silently apply the result to the application's currently selected
account. Polling a terminal result or cancelling again preserves the result.
Cancellation releases the outstanding request. Challenge and login responses are
bounded to 4,095 and 8,191 UTF-8 bytes, respectively. Each request times out after
10 seconds. The application owns polling and any explicit subsequent attempt.

Errors preserve the Mesh client result numbers: 1 invalid origin, 2 invalid
identity, 3 invalid payload/response, 4 challenge failure, 5 signing failure,
6 login request failure, 7 authentication rejection, and 8 two-factor required.
Transport failures also carry their original HTTP-module error. Successful
preparation corresponds to result 0. There are no retries, redirects or legacy
protocol-domain attempts. A two-factor challenge is terminal; a subsequent
operation receives the user's code explicitly.

`records.ts` implements signed device registration and bearer record transactions
with injected transport, separate ML-DSA-44 account and device signatures.
`records-http.ts` binds the HTTP provider. See [record requests](records.md)
for wire limits, registration hints, cancellation and explicit recovery steps.

`blob.ts` prepares signed private blob GETs through the same C registration and
transaction machinery. The caller owns binary HTTP, decoding and account-change guards. See
[signed blob reads](authorization.md#signed-blob-reads).

`device.c` provisions and validates the ML-DSA-44 device identity.
`storage.c` provides the original bearer and registration-hint codecs with
explicit host provenance and scope checks. See [device and session storage](device-storage.md).

`account.ts` supplies signed account deletion and all five two-factor operations.
`account-http.ts` binds the HTTP provider. See [account operations](account.md)
for action mappings, scope checks and cancellation.

`sync.ts` adds the original resumable page state, page request/acceptance rules,
registration caching and explicitly polled single-shot or paged synchronization.
`sync-http.ts` binds the HTTP provider. See [synchronization](sync.md).

`social.ts` supplies the seven original profile/alias/social requests and their
polled bearer lifetimes. `rewards.ts` supplies claim validation, request bodies,
response parsing and the reward operation. Their HTTP adapters are
`social-http.ts` and `rewards-http.ts`. See [social requests](social.md) and
[reward claims](rewards.md).

`account-request.ts` sends one bearer request to an `/api/v1/` route of the
account's node. `account_request.c` runs the shared challenge, login and bearer
stages with one retry after a 401, and reward claims use the same machine. A
failed request reports its HTTP status beside the result code. Application
errors also carry the bounded response body so callers can distinguish a
rejected action from a network failure. Authentication and transport errors
omit the body. Other modules reach it from C through `ziran_mesh.h`.

`events.ts` validates WebSocket URLs and remote events, with the original
session renewal and two-attempt receive lifetime through injected callbacks.
`release.ts` validates signed release descriptors and canonical signed messages.
See [remote events](events.md) and [signed releases](release.md).

`authorization.c` implements owner-signed grants, registration authorization,
rendezvous claiming and challenge headers. `envelope.ts` seals collection keys
with ML-KEM-768 and ChaCha20-Poly1305. See [authorization](authorization.md) and
[collection-key envelopes](envelope.md) for the released wire contracts.

`oqs.ts` explicitly connects these protocols to the [liboqs module](../oqs/README.md):
`mlKem768Provider()` supplies the envelope provider, `envelopeNonce()` supplies a
fresh nonce, and `verifyGrant()` checks ML-DSA-44 owner signatures. OQS runs the
same liboqs algorithms in ZX on native and browser targets. Applications own
account selection and persistent key storage.

Applications still supply durable key/storage providers, account selection and
record merge rules. End-to-end application integration remains in progress.
Importing an `*-http.ts` adapter or `http.ts` binds the HTTP service. The URL
core has no networking capability.

`blob.startBlobAuthorization(options, transport)` registers the supplied device
and returns one signed request's URL and headers without transferring blob bytes.
`BlobAuthorizationOptions` extends the existing read options with required
`method: "GET" | "PUT" | "HEAD"` and optional `bodySha256`. PUT requires a lowercase
64-character SHA-256 digest of the exact binary body. GET/HEAD sign the empty-body
digest. `startBlobReadAuthorization` continues to authorize GET only.

`revocation.buildDeviceRevocationBody({accountId, appId, deviceId, nonce,
expiresAt}, sign)` returns the existing server JSON or undefined. Send it with
the current bearer session to DELETE `/api/v1/account/devices`. It uses the
existing `mesh-device-revocation-v1` message and injected account signer.

`local.localNodePolicy(json, nodeId, blockedApps)` checks the pinned node and
rejects outward replication for the listed scopes. `pinnedLocalTransport` and
`pinnedLocalBinaryTransport` take `{origin, nodeId, blockedApps, current}` and
probe `/api/v1/node` without credentials before each application request. Both
set HTTP `localOnly: true`, reject redirects and recheck `current()` before
sending or returning data. The binary constructor additionally takes the shared
HTTP `executeBinary` function. Origins must be literal HTTP loopback origins.
`current()` must check the caller's current account, pinned node and explicit
per-node consent; device creation and sign-in never grant that consent. These
APIs create no SSH forwards, discover no peers and enable no synchronization.

The implementations reuse existing Mesh registration and transaction framing,
the shared JSON reader and HTTP validation/provider code. The revocation message
matches `mesh-server/internal/authn/device_keys.go`; signing remains injected.
No new cryptographic algorithm or transport backend is introduced.

Entity-specific encrypted records, account backups and seed derivation live in `waozi/entity`. Portable Daochi request signing and record serialization remain in `signed_protocol.h` and `record_wire.h`.

Native JSON messages use `ziran/json`'s raw-data codec. `json-wire.h` preserves
Mesh's released number spellings using the value-free shortest-digit core in
`ziran/math`; it does not invoke language getters or serialization hooks.
