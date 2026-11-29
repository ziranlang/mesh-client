# Changelog

## Unreleased

- Use native Ziran procedures for protocol callbacks. Go callers use native
  function values; the C test hosts supply the generated procedure context.

- Let callers of low-level login, device-registration and transaction preparation
  explicitly select the node's released Daochi signed-message protocol through
  `SignedProtocol`. The default remains Mesh. Message and transaction-header
  contexts always agree; invalid selections fail without signing or retrying.
  Existing clients retain their transport headers and account/encryption data.
  See [signed protocols](docs/signed-protocols.md).
- Select the checked native compiler used by maintained TSX consumers.
