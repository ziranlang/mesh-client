# Signed-release source review

Reviewed 2026-12-10. This is an internal review of the C release parser, its
native registration, thin TypeScript declarations and shared JSON span boundary.
It is separate from the module's account, transport and key-provider reviews.
Local behavior comparisons support the review; they are not an independent
cryptographic assessment.

The parser bounds the input to 65,536 UTF-8 bytes and nesting to 64. It validates
the complete JSON value before looking up fields. Lookup retains the first
literal field spelling, including duplicate-field behavior. Numeric fields
retain finite decimal arithmetic, the released exponent cap and signed 32-bit
nonnegative integer limits. Field buffers include a reserved terminator;
embedded NUL bytes retain their explicit lengths. UTF-8 validation follows
escape decoding. Array lengths, variant order, dependency order, identifier
syntax, hashes and artifact sizes are checked before verification.

Message construction writes only validated bounded fields into a checked
4,096-byte buffer. The largest accepted field combination fits within that
capacity. Numeric formatting is locale-independent decimal integer formatting.
Text writes use explicit lengths, including NUL and control bytes, preserving
the released signed message. The signature and public key decode to 64 and
32 bytes. An invalid key or signature never reaches the callback. Callback
arrays and parsed fields remain rooted across callback execution, and the
second released signing domain receives the same key and signature arrays.
Rejected verification returns an entirely empty invalid result. Artifact
SHA-256 comparison accumulates differences across all 64 hex characters.

Remaining caller and protocol responsibilities:

- The caller must select a trusted publisher key and provide a correct
  verifier. The parser does not establish trust in a key obtained from a server.
- The caller must enforce the intended app, supported runtime/APIs, sequence
  rollback policy, dependency policy and the actual downloaded artifact hash.
- The released runtime string permits control characters. They remain signed
  with their original bytes; the format has no additional delimiter escaping.
  Changing this grammar requires a separately versioned protocol decision.
- The existing `daochi-zib-release-v2` signing domain remains accepted after a
  rejected current-domain signature. The parser has no clock-based retirement
  policy. The C port does not add another accepted domain.
- The released signing scheme is Ed25519, a classical signature scheme. This
  source review does not establish post-quantum release authentication, audit
  the caller's cryptographic provider or certify the complete package updater.

Temporary differential checks covered parsed results and every verifier input,
including both released message domains, callback mutation, malformed documents,
numeric limits, duplicate keys, escaped Unicode, NULs and capacity boundaries.
The original JSON member interface was compared separately to preserve its
existing field-name decoding, raw value spellings and nesting behavior.
Explicit garbage collection inside verification callbacks preserved the same
results and byte arrays. A real Ed25519 provider accepted signatures for both
released domains and rejected changed fields, signatures and public keys.
Native, WebAssembly and private Chromium comparisons agreed. Android checks
compiled these sources for both ARM targets; they did not install an app.
