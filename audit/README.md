# Mesh client source review

Reviewed on December 10, 2026. `report.json` identifies the production
sources and their exact SHA-256 digests. The review covers the local
Mesh client, including protocol parsers, key handling and provider
interfaces. A private Mesh node was used for interoperability. The review
excludes production deployments and their device storage configuration.

The C signed-release follow-up is documented in [release.md](release.md).
It reviews parser bounds, exact signed bytes, callback lifetimes and caller
trust responsibilities separately from the account and transport review.
The local comparisons include native and browser execution, explicit callback
collections and real Ed25519 verification of both released signing domains.
Android evidence for this change is compilation, without an installation.

Account challenge preparation binds the account and client ID through the
request body digest, alongside the server nonce in the signing message.
`login_wire.c` captures the selected origin and identity and returns that
scope with the login result. Record requests use the scoped session and
sign device data through an Ed25519 key. Device signatures and the
surrounding TLS certificate chain provide classical authentication.

The collection-key envelope binds the account, grant, node, application,
collection, key ID and recipient public-key digest in its authenticated
metadata. It validates supplied ML-KEM key material and wipes malformed
provider secrets it receives. The recipient must still verify the external
owner signature, grant lifetime and rights before using a collection key.
The module cannot guarantee that the ZX heap or other copies of secret
strings are erased. Earlier native and browser interoperability tests exercised
ML-KEM-768 through liboqs and ML-DSA-44 through the previous browser provider.
The current Mesh account-key codec uses the caller's ML-DSA-44 provider. The
native follow-up exercised the shared C OpenSSL provider. [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

The MRV2 record format authenticates the key ID, schema and authoritative
record identity. The v1 envelope preserves the released layout, which
carries the key ID outside the AEAD metadata. A v1 reader must supply an
approved key mapping. Both formats rely on the caller for unique nonces
and appropriate storage and access decisions. Backups use the released
fixed Argon2id v1.3 settings. Opening authenticates the ciphertext before
validating and returning the account key.

Online backups share this codec and the compare-and-write installation identity.
The signed challenge produces a bearer session scoped to the selected origin,
account and client ID. GET reads the stored state, POST uploads ciphertext,
salt and verifier, and DELETE removes the selected account’s remote backup.
`backup_wire.c` validates the response shape, bounds requests and checks
current selection before sending and before returning results. Entity reuses
its bearer in memory within the recovery dialog and clears it when selection
changes or the dialog closes. An authorization rejection drops that cached
session. An ambiguous deletion requires a fresh status check before another
removal. A cancellation can stop the client from applying a result even if the
server has already applied the request. The released subsequent requests use
bearer credentials, with proof of possession limited to login.

Signed backup login carries a second factor in the released `two_factor_code`
JSON field. The signature covers that field as part of the request body. The
server’s browser preflight omits the optional `X-Mesh-2FA` header. The client
distinguishes missing, rejected and rate-limited factors and clears its
pending code reference on send or cancellation. Protected transport and
redaction of authentication request bodies and headers remain necessary.

Restore enforces the released fixed work factors, rejects salt and public-ID
mismatches, and leaves account selection to the caller. The proof remains
stable for a given password and salt. The strict Mesh origin policy requires
HTTPS outside loopback and the HTTP providers reject redirects. The server’s
throttling and the account owner’s password strength remain part of the
protection. The review compared the protocol with NIST guidance on protected
channels, session secrets, rate limiting and replay resistance.
[NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html).

Earlier private Chromium tests used the released Mesh server with a disposable database.
They verified encrypted-only backup storage, public ID and username recovery,
wrong-password rejection, explicit restore and persistence after reload. Backup
management tests also observed a signed GET changing from absent to stored and
back to absent, 401 responses to unsigned GET and DELETE, cancellation before
removal, a failed DELETE followed by explicit status refresh and a single
successful removal. Local encrypted file save still worked after removal.
A separate run enrolled a disposable account through the native Mesh provider
and exercised the backup dialog in Chromium. Typed invalid-code feedback
preserved the action for a retry. The provider accepted a formatted recovery
code and an authenticator code and confirmed the backup upload and removal.
Deployed TLS, client-side enrollment and live throttling thresholds were outside
these runs.

The Inbe v6 client compares and creates the shared client ID and device key in
caller-owned storage. Concurrent starters reread the durable winner. Each app
supplies its collection predicate and its own store. The wire layer bounds
pages and authenticates live ciphertext against the record collection, record
ID and key ID. Timestamps and schema metadata depend on the selected node and
its connection. The released protocol sends content-free tombstones and an
unkeyed content hash. The explicit Habits page metadata setting preserves its
original parser policy.

Ten deterministic ZX fixture results matched the original implementation byte
for byte. A private Chromium and Mesh run started Habits, Practice and Diary
against the same fresh account, verified one registered device identity, and
observed encrypted records from all three apps. A cross-app Practice edit
survived reload, and the installed Diary reopened the saved day.

The shared C module provides the origin check used by login and account
operations. The original Mesh URL primitives are available separately and
accept printable ASCII HTTPS bases, including complete paths. They are URL
composition helpers. Keep account endpoints on the origin check, and choose
base URLs and routes at the application boundary. Chromium and Linux
fixtures exercised the same C implementation against the released URL
semantics and the Entity origin policy.

The C implementation follow-up reviewed the account key and recovery codecs,
session parser, signing request, authorized backup methods and asynchronous
restore. `keys.c` checks the public ID and validates possession through the
key provider. `backup.c` bounds the released envelope and authenticates its
header and ciphertext before parsing a recovery document. `backup_operation.c`
checks the derivation reply and clears working key arrays. A password, recovery
document or bearer held as a managed string keeps the runtime's normal lifetime.
The recorded work factors and the proof's lifetime still follow the released
protocol. `policy.c` bounds password encoding and separates app, device and
record key derivation by label. `native.json` registers the same implementation
on the supported targets. Its TypeScript facades request native functions from
`ziran`.

The follow-up's private native executable accepted a valid login response,
rejected invalid numeric statuses, exercised expiry and clock rollback, and
reported an invalid second factor. It generated a fresh account, sealed and
opened a Unicode recovery document, and rejected a wrong key and changed
ciphertext. The C sources passed a strict C99 compile. This check used the
current source and the real signing provider. The earlier browser protocol
observations refer to the preceding client implementation.

The manifest follow-up reviewed `b885a78`. It traced the libcurl default
User-Agent, the Storage dependency and the shared HMAC-SHA-256 refactor.
The refactored HMAC uses the same SHA-256 digest, block size and inner and
outer padding. The Mesh provider sources matched their review hashes.

The Android host dependency follow-up reviewed `6df9c83`.
The shared host resolves app Java classes through the application class
loader on native-created threads. The provider source files matched
their review hashes and the manifest pins match the current cohort.

The package dependency follow-up reviewed `ea0ff77`. The
manifest aligns the exact dependency commits with the shared C bytes
revision. The previously reviewed provider source hashes matched.
The bundle includes the sync store type declarations as an asset.

The SDK follow-up reviewed `d7589e4`. Reviewed the migration from a raw
account store types asset to four named type exports in the compiled inbe-
sync declaration. Checked that no type export executes at runtime. Traced
Text UTF-8 validation and the changed HTTP, storage, signing, Host, and sync
dependency pins in the current package graph.

The declaration refresh advances the peer manifest pins for
ziran/argon2id@02f35d036d6c, ziran/bytes@346b36e1d0ea, ziran/crypto-
module@58955b1a25ea, ziran/ed25519@e98e381be89b, ziran/host@3e9b517b8be8,
ziran/http@592c6d54c776, ziran/mldsa44@4e87f6085834, ziran/oqs-
module@c3a83b67a404, ziran/rpc@aa524f03ef9c, ziran/storage@e626bcebd723,
ziran/sync@7870baa88ef1, ziran/text@699ee8292af7, ziran/time@7cd3f8b2353b.

Verified exact SDK peer pins for ziran/ed25519@f2fabad1f9e5,
ziran/mldsa44@d6e43faaa42d, ziran/storage@1cb610c4ab74. The storage C port
retains the typed document, account-scope and compare-and-write contracts
used by this module.

The HTTP dependency follow-up compares the Mesh call sites with
`ziran/http@4a55de21dd4a`. The HTTP request methods and bounds, transfer IDs,
result states, status codes and optional ETags are preserved by the typed C
client. The HTTP review records 58 result and wire comparisons, a local
libcurl and private Chromium run, and builds for both Android ABIs. This
follow-up changes the package pin. Existing Mesh findings retain their
recorded disposition.

## Follow-up 2026-12-10

Source baseline `e088096`. The package pins the reviewed typed HTTP client and Storage at 45c5983f81a8cb9a7b294653a85285cc50291449. The Storage diff since the Lua text compatibility revision contains only its source review and matching fingerprints. The dependency reviews cover request validation, transport ownership and text conversion.

Local checks compared 698 Linux and browser outputs and reopened the same client ID using the pinned Storage provider on Linux and in Chromium.

## Follow-up 2026-12-10

Source baseline `25f7f42`. The C collection-envelope implementation preserves the released ciphertext and header field order, verifies recipient and grant scope, and clears temporary secrets, used shared-secret arrays and invalid key buffers. The typed browser facade preserves the provider key-array identities. The account C bindings retain the signed deletion body, request bounds, reentrant cancellation and cached terminal results.

Local checks compared 324 account and envelope results in Linux and Chromium with the original implementation, including real ML-KEM providers, byte-exact signed requests and transport callbacks. The Linux origin suite matched 698 results, and the Habits storage fixture matched 230 lines. Strict C99 compilation, the unsigned APK for both ARM ABIs, make check, npm run format:check and npm run check:habits passed.

## Social follow-up 2026-12-10

Source baseline `7097da4`. Reviewed the native Social wire builders, UTF-8 query and alias byte limits, legacy JSON escaping, strict action paths, scoped bearer credentials, session replacement, login signing, one unauthorized retry and transport polling and cancellation. Shared login preparation and acceptance use the existing account provider. The typed adapter keeps the caller’s bound session live across native and browser calls.

Local Linux and private Chromium matched all 492 original TypeScript cases, including complete outbound request objects, signing messages, session replacement, reentrant pending cancellation and cached terminal results. Linux clients both completed the same eight-operation lifecycle against a fresh private Mesh node with real ML-DSA-44 login and a rejected cached bearer. Strict C99, make check, Habits, Practice and Diary entry checks and both Android ARM APK builds succeeded. Scoped formatting passed. Global formatting reported an unrelated Breeze stylesheet parse error.

## Sync follow-up 2026-12-10

Source baseline `656c647`. Reviewed raw JSON spans, cursor field bounds, bytewise ordering, request limits, snapshot lifetime, cancellation and recovery. The host commits each accepted page before the operation adopts its cursor. The typed adapter retains the caller's transport across page callbacks on all targets.

The original TypeScript and C matched 854 Linux and Chromium rows, including malformed and oversized cursors, raw request bodies, retry and cancellation traces, and merge rejection. Both Linux clients uploaded 66 encrypted records to a private Mesh node using real account and device signatures, cancelled after committing 64, then resumed the final two and verified the decrypted documents. Strict C99, `make check`, Practice, Diary and both unsigned Android ARM builds passed. Habits passed its normal checks using committed `896652b` in private scratch. The active Habits manifest and lock described different dependencies. Scoped formatting passed. Global formatting reported `apps/waozi/habits/host/installed-client.ts`.

## Records follow-up 2026-12-10

Source baseline `f78fefe`. Reviewed canonical v1 metadata and envelope fields, MRV2 frame bounds,
Base64url and AEAD calls, scoped session snapshots, exact registration and
transaction transcripts, the two replay attempts, one re-registration after a
cached device rejection, and callback lifetimes across polling and
cancellation.

Local verification matched 266 released Linux and Chromium cases byte for byte,
24 independent libsodium v1 and v2 encryption comparisons and a clean ASan and
UBSan run. Both clients used a private Mesh node for a signed 66-record
encrypted upload, cancellation after 64 records and exact two-record resume.
The canonical unsigned APK linked arm64-v8a and armeabi-v7a. Habits, Practice
and Diary passed stock TypeScript and Tao checks.

## Events and rewards follow-up 2026-12-10

Source baseline `5a3147e`. Reviewed node origin and event account binding, raw
JSON field and number bounds, reward name and body validation, bearer status
handling, the signed login and retry sequence, callback lifetimes and terminal
result identity across Linux and WebAssembly.

Local verification matched all 439 released Linux, Chromium, ASan and UBSan
cases byte for byte. A private Mesh node exercised a WebSocket 401 and signed
login, ready and change frames after an encrypted upload, and live reward
statuses 401, 200, 200, 403 and 404. Both unsigned Android ARM builds linked.
Habits, Practice and Diary passed stock TypeScript and Tao checks.

## Crypto and Argon2id dependency review 2026-12-10

The Mesh manifest pins Crypto `74200ed70a687f5ce7c567012d3869219d892d1c` and
Argon2id `b0a9b32401971d402e9989240a2d5b0bbd991c9a`. Argon2id pins the same Crypto
revision. The audited Mesh native source baseline is `5a3147e`.

## Entity, device and storage follow-up 2026-12-10

Source baseline `af8c32d`. Reviewed the Entity v1 record and chunk key
derivation, sealing and metadata bounds. The review covered the device seed,
public-key and key-ID checks, provider failure passthrough, the captured signer
and seed release. It also covered the bearer settings, scope provenance,
stored-second parsing, media key names and the one-hour registration window.

Local verification matched the preserved TypeScript outputs byte for byte:
320 Entity, 80 device and 419 storage rows on Linux and in Chromium. The ASan
and UBSan runs were clean and identical. The canonical unsigned APK linked
arm64-v8a and armeabi-v7a, and Habits passed the Tao check against this
revision. These codecs make no network calls.

## Inbe codecs follow-up 2026-12-10

Reviewed Inbe ID and cursor validation, the HMAC record key, record sealing
bounds, timestamps and free-note accounting, and the AEAD metadata. The review
covered strict UTF-8 and JSON checks on opened records, content hashes, the
app collection predicate and optional opener, and the v6 request and page
envelopes.

Local verification matched 165 preserved TypeScript rows byte for byte on
Linux, in Chromium and under ASan and UBSan. The canonical unsigned APK linked
arm64-v8a and armeabi-v7a. Habits, Practice and Diary passed Tao checks
against this revision. The request bytes are identical to the previous
implementation.

## Inbe account sync follow-up 2026-12-10

Reviewed the Inbe account sync loop: client and device identity installation
with compare-and-write, pending identity writes, signed login, registration
hint reuse, record exchange paging, finish polling and the retry schedule. The
review also covered stop, the stale-account guard and callback rooting.

A private Mesh node ran the same lifecycle for the previous TypeScript and the
C version, three rounds each with identical output. One client uploaded 20
encrypted records in two exchanges and a second client downloaded them across
a cursor page. The ASan and UBSan run was clean and identical, a synchronous
fixture matched in Chromium, and the canonical APK linked both ARM ABIs.
Habits, Practice and Diary passed Tao checks against this revision.

## Owner authorization follow-up 2026-12-10

Reviewed the native owner authorization: grant checks, exact grant message and
body bytes, the raw member scanner and field limits, the rendezvous, claim and
credential codecs, the owner transaction header and the owner operation.

A 176-row fixture matched the preserved TypeScript on Linux, in Chromium and
under ASan and UBSan. A private Mesh node ran the same owner lifecycle for both
versions: login, device registration, an authorization request, cancellation,
revocation, early cancellation and a scope mismatch. Both Android ARM builds
linked the natives.

The dependency follow-up at `a3c1df8ce6fe` selects Storage `2317e56`,
the reviewed C browser provider. All other manifest fields and reviewed
source fingerprints matched. Normal linked WebAssembly storage suites matched
the TypeScript reference on 36, 38 and 37 assertions in private Chromium.
