# Owner-signed authorization grants

`authorization.c` implements the released Mesh authorization surface
(`authorization.zi`, `authorization_owner.zi` of mesh-client 490dd30) behind the
typed `authorization.ts`. It keeps
the released wire bytes and result codes: grant messages, grant bodies,
authorization requests, claim messages, owner transaction messages and the
`X-Mesh-Tx` header JSON are byte-for-byte the released formats, and the legacy
`daochi-*` constants stay unchanged. The module binds no host: the account
signer, device signer, random source and ML-DSA-44 verifier are injected, and
no server access hides inside a builder.

## Signed blob reads

`startBlobReadAuthorization(options, transport)` in `blob.ts` registers the
supplied ML-DSA-44 device through the bearer session, then returns the URL and
headers for one exact `/api/v1/blobs/<namespace>/<64 lowercase hex>` GET.
It uses the released `mesh-tx-v1` protocol 6 message with method `GET`, the
empty-body SHA-256, a fresh transaction ID and nonce, and both account ML-DSA-44
and device signatures. The signed header is `X-Daochi-Tx`; the bearer and
account/client headers accompany it. Existing owner authorization POST routes
and their wire bytes retain their separate contract.

The operation performs only device registration. It does not download, retry,
select an account or decode bytes. Start the returned binary request promptly
and keep the caller's byte limits and account-change guards. Polling returns
`pending` during registration, then `ready`, `error` or `cancelled`.

`AccountSync.authorizeBlob(namespace, address)` supplies the active session,
account signer and held device. It accepts the original Diary storage
namespaces `entity` and `inbe`; its signing app and returned `scope.appId` are
both `inbe`. It returns `undefined` until that sync has a current ready session.
Stopping the sync cancels pending registrations, and polling a stale operation
returns `cancelled`. The consumer must also cancel its binary request when its
account changes.

Grants carry the original field names (`account_id`, `grant_id`, `request_id`,
`app_id`, `client_id`, `node_id`, `audience`, `signing_key`, `encryption_key`,
`nonce`, `bot_id`, `telegram_id`, `telegram_stars`, `scopes`, `signature`)
under the released checker limits: 64-hex account/client/node keys, 32-hex
grant/request/nonce identifiers, 2,624-hex signing key, 2,368-hex recipient key, 512-byte audience,
one to sixteen strictly ordered scopes, 30-day lifetime, and the telegram
bot/id pairing rules. `collection()` keeps the reserved `account.*` and
`private.inbe.v1.*` prefixes and the four-component visibility grammar.

The original `GrantStorage`/`ViewGrant` pair collapses into one parser:
`readGrantAt(json, at)` parses a grant with the original per-field storage
limits (including the 16,384-byte key envelope and 4,840-hex signature caps)
and `telegram_stars` stays optional, defaulting off. Like the released
`ObjectFields` scanner, unknown members and duplicates fail, and escaped
member aliases decode before matching, so `{"key":1,"\u006bey":2}` cannot
bypass duplicate detection. `wholeJson` accepts one complete value with at
most 1 MiB and optional trailing space.

| Original `mesh_client` API | Ziran API |
| --- | --- |
| `Grant`, `GrantScope`, `RequestedScope`, `SessionChallenge`, `DelegateSession`, `OwnerRendezvous`, `PublicRendezvous` | Same-named interfaces |
| `SyncTransaction` | `SyncTransaction` |
| `LowerHex`, `Identifier`, `Namespace`, `Collection` | `lowerHex`, `identifier`, `namespace`, `collection` |
| `GrantValid` | `grantValid` |
| `BuildGrantMessage` | `buildGrantMessage` |
| `BuildGrantBody` | `buildGrantBody` |
| `ReadGrantAt`, `GrantStorage`, `ViewGrant` | `readGrantAt` |
| `VerifyGrantSignature` | `verifyGrantSignature` with an injected `GrantVerifier` |
| `BuildAuthorizationRequest` | `buildAuthorizationRequest` |
| `BuildIDBody` | `buildIdBody` |
| `HashText` | `hashText` |
| `ReadChallenge`, `ReadCredentialAt` | `readChallenge`, `readCredentialAt` |
| `ReadOwnerRendezvous`, `ReadPublicRendezvous` | `readOwnerRendezvous`, `readPublicRendezvous` |
| `BuildClaimMessage`, `BuildClaimBody` | `buildClaimMessage`, `buildClaimBody` |
| `WholeJson`, `ObjectFields` | `wholeJson`, internal strict field parser |

`verifyGrantSignature(grant, owner_public_key, now, verify)` mirrors the
original: the account ID must equal the SHA-256 of the decoded 1,312-byte
owner key, then the injected `GrantVerifier` (the `modules/mldsa44/keys.ts`
`verify` contract) decides over the exact `mesh-authorization-v1` message.
Every scope line in that message ends with the SHA-256 of its key envelope,
and telegram stars purchases append the released final line.

Owner operations keep protocol v6. `ownerAuthorizationRoute` accepts exactly
`/api/v1/authorization/requests`, `/api/v1/authorization/cancel`,
`/api/v1/authorization/revoke` and `/api/v1/telegram/account/bind`.
`transactionValid` and `buildOwnerMessage` reproduce the `mesh-tx-v1` protocol
6 bytes over the 64-hex transaction fields; `buildOwnerHeader` emits the
header JSON with `signature_context: "mesh-tx-v1"`, separate account and device
ML-DSA-44 signatures encoded as padded Base64URL. `serverNow` applies the login
clock pair within the original 86,400-second window.

| Original `mesh_client` API | Ziran API |
| --- | --- |
| `OwnerAuthorizationRoute` | `ownerAuthorizationRoute` |
| `TransactionValid` | `transactionValid` |
| `BuildOwnerMessage` | `buildOwnerMessage` |
| `BuildOwnerHeader` | `buildOwnerHeader` |
| `ServerNow` | `serverNow` |
| `CreateNonce` | internal over the injected `random` |
| `PrepareOwnerAuthorizationHeader` | `prepareOwnerAuthorizationHeader` |
| `PrepareGrantApproval` | `prepareGrantApproval` |
| `OwnerAuthorizationRequest` | `startOwnerAuthorization` |

`prepareOwnerAuthorizationHeader` returns `{ok:false;code:3}` for a bad route,
empty body or missing signer or device key, and `{ok:false;code:5}` for nonce,
clock, message (2,048-byte), signature or header (8,192-byte) failures — the
original `AUTH_PAYLOAD_FAILED`/`AUTH_SIGN_FAILED` mapping. It draws one tx id
and one nonce from the injected random source, hashes the exact body, signs
once with both keys and never touches the network.

`prepareGrantApproval` signs the immutable grant once instead of signing each
mutation: it requires the grant to belong to the caller's account and app
(code 3 otherwise), builds the grant message, signs it (code 5 on failure) and
returns the released grant body with the signature attached.

`startOwnerAuthorization(options, transport)` mirrors the original
`OwnerAuthorizationRequest` as one explicit polled operation. It registers the
device on every call (the original registers before each owner request), then
sends the owner request with the prepared header as `X-Mesh-Tx` over the
bearer session. It checks the origin, account, client, device key and bound
session up front (codes 1, 2, 3 and 7 exactly like `records.ts`), advances
through `poll()` with `registration` and `request` stages, reports ready with
status and bounded body, maps a 401 to code 7 and any other non-2xx or
transport failure to code 6, and supports `cancel()`. The caller owns the
reply capacity (`maxBytes`, default 5,242,880) and persists nothing.

Signers return `undefined` to refuse signing; refusals map to the released
signature-failure code. The device registration message and body reuse the
released `mesh-device-registration-v1` bytes from `records.ts`.
