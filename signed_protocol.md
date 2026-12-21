# Explicit signed request wire

Compile `signed_protocol.c` with C99 and include `signed_protocol.h`. This is a
portable byte API with libc only, available in the package's `hosts.include`.
It has no ZX runtime dependency or language-specific implementation. Select
`ZX_MESH_SIGNED_PROTOCOL_DAOCHI` explicitly on every call. Other enum values fail.

1. Prepare a `ZxMeshWireIdentity` with a validated account ID, public key hex and
   client ID. `zx_mesh_wire_login_body` returns the compact login JSON in the
   established field order. Hash exactly those bytes, excluding the NUL. Parse
   and validate the challenge in the caller, then pass its nonce and that digest
   to `zx_mesh_wire_login_signature`. Uppercase and mixed-case challenge nonce
   hex is accepted and signed without changing its spelling. Send the signature under
   `X-Daochi-Signature` and account ID under `X-Daochi-User`.
2. Prepare a `ZxMeshWireRegistration` with the existing account and Ed25519 device
   identity, application and client IDs, a fresh nonce and server-adjusted Unix
   seconds. `zx_mesh_wire_registration` signs the registration transcript and
   returns the exact JSON body for `POST /api/v1/account/devices`. Expiry is
   `now + 300`; `now` must be in `1..9007199254740691`.
3. Prepare a `ZxMeshWireTransaction` with fresh transaction ID and nonce, the
   existing account/device IDs, app ID, exact method and absolute path with query,
   a precomputed SHA-256 digest of the exact request body and positive int64
   expiry. `zx_mesh_wire_transaction` invokes account and device signers on the
   same transcript and returns the exact JSON value of `X-Daochi-Tx`.

Methods are `GET`, `POST`, `PUT`, `HEAD` and `DELETE`. All methods sign the
caller-supplied body digest; empty requests still require the digest of the empty
body. No body is copied or hashed here. The transaction transcript is LF-separated
and LF-terminated: `daochi-tx-v1`, `6`, transaction ID, account ID, app ID, device
ID, method, path, body digest hex, nonce, decimal expiry. Login starts with
`daochi-sync-v1`, `POST`, `/api/v1/sync/login`, digest hex, nonce. Registration
starts with `daochi-device-registration-v1`, account ID, app ID, device ID, client
ID, device public key hex, nonce, decimal expiry. These also end in LF.

Signers use the existing Mesh message-in/hex-signature-out provider contract,
adapted to plain C pointers and lengths. The account callback must return 4840
lowercase hex digits (ML-DSA-44), and the device callback 128 (Ed25519). The
provider must validate that keys belong to the supplied identity and reject
mismatches. Serialization validates encodings, not identity/key relationships or
cryptographic signatures. The caller owns entropy, challenge parsing, identity
validation, clock selection and transport. No account, private key, network,
retry, protocol negotiation or fallback is implemented by this API.

All strings are NUL-terminated and input/output buffers must not overlap. IDs,
nonce and transaction IDs are 64 lowercase hex digits; account public keys are
2624 and device public keys 64. The login challenge nonce also accepts uppercase
hex, preserving the server's exact spelling. App/client strings are 1–128 printable ASCII
bytes excluding whitespace, quote and backslash; paths are 1–1024 under the same
byte rules and start with `/`. Values outside this documented subset fail rather
than being normalized. The header names and output capacity constants are in the
header. Capacities include the terminator. Return value is 1 on success and 0 on
invalid input, short output or provider failure; writable outputs become empty
on failure. Signer callbacks must honor the supplied capacity.

Reuse decision: the existing BSD-3-Clause `login_wire.c` and `records.c` own the
Mesh compact JSON field ordering, transcript structure and signature callback
contract. Those paths are coupled to ZX values and retain their Mesh labels and
device-signature behavior. This small C99 serializer expresses the established
explicit Daochi labels and Ed25519 device signature size without adding crypto
or importing any application implementation. It uses no external library code.

Run `python3 signed_protocol_test.py` for a single-job strict C99 build and offline
byte-for-byte fixtures. The tests capture signing inputs and supply deterministic
hex outputs; they verify serialization and provider failure propagation, not
cryptographic correctness, live server acceptance or installation. They use the
normal `build/` directory and remove their shared object afterwards.
