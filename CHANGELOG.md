# Changelog

## Unreleased

- Keep authorization requests alive during memory cleanup to prevent intermittent upload crashes.

- Authorize moving a blob to the trash and back.
- Type the headers of a prepared login or account deletion again.

- Fixed: a rare crash or wrong key when memory was cleaned up while saving a new client id.

- Use the JSON module's raw-data codec with the existing Mesh number spelling.

- Pin `http bff0d365`, which pins the committed `host` byte-string revision, `json 12c186f3`, `crypto 116a47f5` and `storage c099c5dc`.

- Add the `password` entry for the Mesh password credential v1: canonical
  sign-in names, exact-byte password checks, the Argon2id proof, password
  grants, signed enrollment and change, session logout and the
  `account-password-v1` capability probe. Login accepts an optional
  `passwordGrant`; without it the body is unchanged.
- Compare bound account-request sessions without the Lua runtime.

- Move account backups, Entity record encryption and seed derivation to waozi/entity; retain portable Daochi wire APIs and recovery documents.

- Share the exact v1 record AAD and envelope serializer through a portable C99
  header, reused by the existing record API with its encryption provider unchanged.
- Add explicit portable C99 SignedProtocolDaochi login, device registration and
  GET/POST/PUT/HEAD/DELETE transaction serialization with precomputed body
  digests and caller-owned signers, preserving the existing Mesh wire paths.
- Preserve the original hex letter case of Daochi login challenge nonces in
  the signing transcript.
- Add pinned loopback transports that check node identity and outward app
  replication policy before every request, including binary blob operations.
- Support canonical signed blob PUT/HEAD operations and device revocation bodies
  using the existing account signer and server wire format.
