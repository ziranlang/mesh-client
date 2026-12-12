# Mesh device identity and persistence

`createDevice` generates an independent ML-DSA-44 key pair using `generate`,
`publicKey` and `sign` from `../mldsa44/keys.ts`. The device ID is the lowercase
SHA-256 digest of the 1,312-byte public key. Never reuse the account private key
as an installation key.

Entity and Habits share `device.mldsa44.key`. Store the 5,120 hex characters
from `identity.exportPrivateKey()` without a line ending. Use a conditional
write when the file is missing. Load it with `readDevicePrivateKey` and stop
on a malformed file. Breeze's `writeDeviceSettings` and `readDeviceSettings`
use the `sync_device_mldsa44_private_key`, `sync_device_mldsa44_public_key`
and `sync_device_mldsa44_key_id` fields. The reader checks the public key and
ID against the derived values before returning a signer.

Older Inbe and Breeze installs keep `device.key` and their original settings.
The server accepts their Ed25519 device proofs through December 12, 2027 UTC.
Current clients register the new key separately and never retry a failed
operation with the older key. The account and collection keys do not change.

Call `identity.release()` after the last signing operation, including when a
session is abandoned. It drops the internal private key reference and disables
export and signing, including through a previously captured `device.sign`.
The application controls copies of exported keys and settings.

`storage.c` implements the session and registration codecs, and `storage.ts`
provides the typed bindings. They use the original Breeze bearer settings, `sync_auth_token`,
`sync_auth_token_expires_at`, `sync_auth_server_time`, and
`sync_auth_login_local_time`. Times are decimal Unix seconds. The stored
expiry already incorporates the 30-second login margin. The original fields
omit profile metadata, so the restored session starts with alias and picture
unknown. `mediaSessionKeys` gives the original Breeze names for a separate
media-node token. Entity and Habits originally held their bearer sessions in
memory.

The host supplies the provenance of the stored settings and the current
`SessionScope` to `readSession`. A bearer is usable only for that node origin,
account, app and client, before its expiry and at or after its local login
time. The legacy values carry no scope. Read the values with provenance from
the same saved record, or from a storage location already bound to that scope.
`writeSession` returns values for the host to save with that provenance.

The Mesh registration-hint JSON uses `server`, `account`, `app`, `client`,
`device`, `public_key`, and `expires_at`. `readRegistration` and
`writeRegistration` check the six scope fields and the original one-hour
window against the supplied device and clock. Pass a saved bearer and its
associated hint to `restoreSession` to get `session` and optional `registered`
values for the record operation. A bad hint can be discarded while keeping a
valid bearer.

The host owns reads and writes. Save the bearer and its hint together, and
discard the prior hint on login, bearer rejection, logout or any scope change.
Use `clearSessionSettings()` when clearing a legacy bearer, and remove its
stored registration JSON in the same update. A device change invalidates the
hint through its key ID and public key. The codecs perform no storage or
network calls.
