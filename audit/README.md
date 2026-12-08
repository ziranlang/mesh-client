# Mesh client source review

Reviewed on December 8, 2026. `report.json` identifies the production
sources and their exact SHA-256 digests. The review covers the local
Mesh contract, including protocol parsers, key handling and provider
interfaces. It does not cover a deployed Mesh server or device storage.

Account challenge preparation binds the account and client ID through the
request body digest, alongside the server nonce in the signing message.
`login.ts` captures the selected origin and identity and returns that
scope with the login result. Record requests use the scoped session and
sign device data through an Ed25519 key. Device signatures and the
surrounding TLS certificate chain provide classical authentication.

The collection-key envelope binds the account, grant, node, application,
collection, key ID and recipient public-key digest in its authenticated
metadata. It validates supplied ML-KEM key material and wipes malformed
provider secrets it receives. The recipient must still verify the external
owner signature, grant lifetime and rights before using a collection key.
The module cannot guarantee that the ZX heap or other copies of secret
strings are erased. Native and browser interoperability tests exercised
ML-KEM-768 and ML-DSA-44 through liboqs and Noble respectively. [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

The MRV2 record format authenticates the key ID, schema and authoritative
record identity. The v1 envelope preserves the released layout, which
carries the key ID outside the AEAD metadata. A v1 reader must supply an
approved key mapping. Both formats rely on the caller for unique nonces
and appropriate storage and access decisions. Backups use the released
fixed Argon2id v1.3 settings. Opening authenticates the ciphertext before
validating and returning the account key.

The shared C core provides the origin check used by login and account
operations. The original Mesh URL primitives are available separately and
accept printable ASCII HTTPS bases, including complete paths. They are URL
composition helpers. Keep account endpoints on the origin check, and choose
base URLs and routes at the application boundary. Chromium and Linux
fixtures exercised the same C implementation against the released URL
semantics and the Entity origin policy.
