# Mesh client source review

Reviewed on December 9, 2026. `report.json` identifies the production
sources and their exact SHA-256 digests. The review covers the local
Mesh client, including protocol parsers, key handling and provider
interfaces. A private Mesh node was used for interoperability. The review
excludes production deployments and their device storage configuration.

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

Online backups share this codec and the compare-and-write installation identity.
The upload obtains a scoped bearer through signed login and sends the ciphertext,
salt and verifier to that same origin. Restore enforces the fixed work factors,
rejects salt and public-ID mismatches, and leaves account selection to the caller.
The released restore proof stays the same for a given password and salt. Its
transport uses the strict Mesh origin policy and the HTTP providers reject
redirects. The node's throttling and the account owner's password strength
remain part of the protection. The source review compared these properties with
NIST's channel, throttling and replay guidance for network authentication.
[NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html).

A private Chromium run against the released Mesh server verified signed upload,
encrypted-only backup storage, one rejected password, explicit selection and
account persistence after reloading the app. The test used a loopback server.
Production TLS, username recovery and two-factor enrollment were outside that run.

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

The shared C core provides the origin check used by login and account
operations. The original Mesh URL primitives are available separately and
accept printable ASCII HTTPS bases, including complete paths. They are URL
composition helpers. Keep account endpoints on the origin check, and choose
base URLs and routes at the application boundary. Chromium and Linux
fixtures exercised the same C implementation against the released URL
semantics and the Entity origin policy.
