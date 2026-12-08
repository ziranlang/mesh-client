# Encrypted collection key envelopes

`envelope.ts` ports the released Mesh envelope for approved collection keys
(`envelope.zi` of mesh-client 490dd30). An approved grant scope carries a
`key_envelope`: an ML-KEM-768 encapsulation of the 32-byte collection key
under the grant recipient, sealed with ChaCha20-Poly1305 over the
grant-bound AAD. The legacy `daochi-collection-key-v1` protocol constants are
released bytes and stay unchanged. The module binds no host: the ML-KEM-768
provider and the nonce random source are injected, and the AEAD comes from the
portable `modules/crypto/chacha20-poly1305` module.

The injected provider mirrors the original oqs contract over `number[]`
bytes: `keygen()` returns 1,184-byte public and 2,400-byte secret keys
(exact lengths are validated, and failures cleanse nothing because nothing
was created), `encapsulate(public_key)` returns a 1,088-byte ciphertext and
32-byte shared secret, and `decapsulate(ciphertext, secret_key)` returns the
32-byte shared secret. A native, browser or Android liboqs provider can
implement this interface without touching the protocol code.

| Original `mesh_client` API | Tao API |
| --- | --- |
| `EncryptionKeys` | `EncryptionKeys` (`public_key`, `secret_key`) |
| `CreateEncryptionKeys` | `createEncryptionKeys(kem)` |
| `EncryptionPublicHex` | `encryptionPublicHex(keys)` |
| `ClearEncryptionKeys` | `clearEncryptionKeys(keys)` |
| `BuildEnvelopeAAD` | `buildEnvelopeAAD(grant, scope)` |
| `SealCollectionKey` | `sealCollectionKey(grant, scope, key, kem, random)` |
| `OpenCollectionKey` | `openCollectionKey(grant, scope, keys, kem)` |
| `MlKem768KeyPair`/`Encapsulate`/`Decapsulate` | injected `MlKem768Provider` |
| `SecureRandom` (12-byte nonce) | injected `random` |
| `ChaCha20Poly1305Seal`/`Open` | `modules/crypto/chacha20-poly1305` `seal`/`open` |

`buildEnvelopeAAD` reproduces the original 512-byte-capped AAD exactly:
`daochi-collection-key-v1\nML-KEM-768\nChaCha20-Poly1305\n` followed by the
grant account ID, grant ID, node ID, app ID, scope collection, scope key ID
and the SHA-256 of the decoded recipient key, one `
`-terminated line each.
It re-checks the released grant and scope validation before hashing.

`sealCollectionKey` requires a 32-byte collection key, encapsulates under
`grant.encryption_key`, draws one fresh 12-byte nonce from the injected
random source, seals key plus Poly1305 tag over the AAD, wipes the shared
secret on every path and returns the released JSON:
`{"version":1,"kem_ciphertext":"…2176 hex…","nonce":"…24 hex…","ciphertext":"…96 hex…"}`.
Any provider, nonce or AEAD failure returns `undefined`.

`openCollectionKey` requires the caller's own key pair: its public hex must
equal `grant.encryption_key`, exactly like the original recipient check. The
envelope JSON parses strictly — unknown members, duplicates, wrong version or
wrong hex lengths fail — and the caller's key envelope JSON must be one
complete value. After a successful decapsulate the shared secret is wiped
whether or not the AEAD opens, and failures expose no key bytes.

`clearEncryptionKeys` wipes and empties both arrays, mirroring the original
cleanse-and-zero behaviour. Grant and scope values are validated with the
same checkers as `authorization.ts`; this module never decides who may read a
collection — the approved grant does.
