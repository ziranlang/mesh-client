# Changelog

## Unreleased

- Update the Oqs dependency to `1b46c469` with its liboqs edge resolved at
  `3ad27a39` so locked builds and CI use the verified post-quantum sources.

- Lock Ziran `101b3d2f` so portable bundles built from this package's lock
  run under the same compiler as downstream applications.

- Release verification keeps message buffers in native Ziran vectors on C and
  Go, avoiding a C free of Go-owned memory.

- Let clients select the released Daochi signatures for login and sync with
  `Client.signed_protocol`. The default remains Mesh and the selected protocol
  applies through device registration and request retries.

- Use native Ziran procedures for protocol callbacks. Go callers use native
  function values; the C test hosts supply the generated procedure context.

- Let callers of low-level login, device-registration and transaction preparation
  explicitly select the node's released Daochi signed-message protocol through
  `SignedProtocol`. The default remains Mesh. Message and transaction-header
  contexts always agree; invalid selections fail without signing or retrying.
  Existing clients retain their transport headers and account/encryption data.
  See [signed protocols](docs/signed-protocols.md).
- Select the checked native compiler used by maintained TSX consumers.
