# Changelog

## Unreleased

- Add pinned loopback transports that check node identity and outward app
  replication policy before every request, including binary blob operations.
- Support canonical signed blob PUT/HEAD operations and device revocation bodies
  using the existing account signer and server wire format.
