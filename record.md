# Encrypted record payloads

`record.c` implements the released Mesh record v1 and v2 formats from the
original Mesh client. `record.ts` provides the typed bindings. It uses the SDK's portable XChaCha20-Poly1305 and canonical unpadded
Base64url modules, without binding a service, generating keys or nonces, selecting
an account or starting transport. The caller supplies a content key and a fresh
24-byte nonce for every seal under that key.

`RecordMetadata` uses the original names: `account_id`, `app_id`, `collection`,
`id`, and `schema`. Account IDs are exactly 64 lowercase hex characters. Other
metadata contains only ASCII letters, digits, `-`, `.`, `:`, and `_`, with the
original field limits. `RecordHeader` also carries `key_id`.

`recordAAD` emits the exact sorted JSON metadata used by v1. `sealRecordV1`
returns the original JSON envelope, with `aad`, `alg`, `ciphertext`, `key_id`,
`nonce`, and `profile: "daochi-record-v1"`; ciphertext includes the Poly1305 tag.
The original 8 MiB plaintext limit applies. `openRecordV1` requires this canonical
AAD spelling and unique envelope fields. It checks the supplied authoritative
metadata before authenticating and returning bytes. As in the released protocol,
v1's `key_id` is a routing field outside the authenticated metadata; the caller
must use its own approved key mapping.

`sealRecordV2` returns the original single Base64url encoding of the `MRV2`
frame: magic, nonce, one-byte key ID length, key ID, one-byte schema length,
schema, and authenticated ciphertext. Its AAD is the original newline-separated
`mesh-record-v2` identity, key ID and schema, capped to the original 768-byte
AAD buffer. `openRecordV2` takes the authoritative record identity, key, payload
and an explicit maximum plaintext size, corresponding to the original caller's
output capacity. It authenticates the embedded key ID and schema before returning
them with the plaintext. It does not inspect v1 after a failed v2 decode.

Both versions return `undefined` on invalid input or failed authentication;
opening exposes no plaintext until authentication succeeds. Callers own input
buffers, returned plaintext and their lifetimes. These functions do not merge
records or write any local state.

Temporary local native and Chromium checks compare complete v1 and v2 envelopes
with independent libsodium encryption for eight payload sizes (including empty,
partial-block and 4096-byte payloads), plus an HChaCha20 known-answer vector,
round trips, foreign record identity, tampering and Base64url limits. Compression,
collection-key exchange and application record merge engines are separate work.
