# Changelog

## Unreleased

- Add explicit portable C99 SignedProtocolDaochi login, device registration and
  GET/POST/PUT/HEAD/DELETE transaction serialization with precomputed body
  digests and caller-owned signers, preserving the existing Mesh wire paths.
- Add pinned loopback transports that check node identity and outward app
  replication policy before every request, including binary blob operations.
- Support canonical signed blob PUT/HEAD operations and device revocation bodies
  using the existing account signer and server wire format.
