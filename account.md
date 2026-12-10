# Mesh account operations

`account.ts` accepts an explicit `Transport`. `account-http.ts` supplies the
HTTP host implementation through `account(options, action)` and
`deleteAccount(options)`. The host advances operations with `poll()` and can
stop an in-flight request with `cancel()`. Terminal results
carry the origin, account ID and client ID captured at creation. On an account
switch, cancel outstanding operations and check that a result still belongs to
the active scope before applying it. Deletion may already have reached the
server when cancelled.

| Original `mesh_client` API | Ziran API |
| --- | --- |
| `BuildDeleteBody` | `buildDeleteBody` |
| `BuildTwoFactorActionBody` | `buildTwoFactorActionBody` |
| `DeleteAccount`, `BeginDeletion` | `startDeletion` |
| `DeleteAccountWithTwoFactor` | `startDeletion` with `twoFactor` |
| `PollDeletion`, `CancelDeletion` | The returned operation's `poll()`, `cancel()` |
| `GetTwoFactorStatus` | `startAccount` with `two-factor-status` |
| `SetupTwoFactorTotp` | `startAccount` with `two-factor-setup` |
| `ConfirmTwoFactorTotp` | `startAccount` with `two-factor-confirm` |
| `DisableTwoFactor` | `startAccount` with `two-factor-disable` |
| `RegenerateTwoFactorRecovery` | `startAccount` with `two-factor-recovery` |

`prepareDelete` implements the original shared `PrepareDelete` step. Deletion
fetches a fresh sync challenge and signs the exact outgoing JSON body's SHA-256
with the injected ML-DSA-44 account signer. Supply the optional `twoFactor`
code for `X-Mesh-2FA`. For 2FA confirmation and disable, pass
`revokeOtherSessions: true` to request revocation. Recovery regeneration
supplies the code field alone. The app controls any recovery-code or TOTP
setup response it reads.

2FA operations take a `BoundSession` from `startLogin` or the scoped storage
reader. They check the session against the caller's origin, account, client
and clock before starting. An HTTP 401 reports code 7 to the caller, which
owns session invalidation and can explicitly log in again. A deletion 401
with `2fa_required` reports code 8. HTTP status and raw bounded response text
are available for the five 2FA operations. A status of 0 means no HTTP
response was accepted.

The original deletion challenge and response buffers allow 4,095 bytes each.
The deletion body allows 4,095 bytes and 2FA action bodies 255 bytes. Both
operations use the existing `nodeOrigin` and a 15-second timeout per request
by default. The caller can set `timeout` in milliseconds. For 2FA requests
it can also set `maxBytes`, which defaults to 4,095 bytes and accepts up to
5,242,880. Cancellation returns the original deletion code 6 alongside the
explicit `cancelled` state.
