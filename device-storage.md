# Mesh device identity and persistence

`device.c` implements the device identity and `device.ts` provides the typed
bindings. It takes an injected Ed25519 provider with `generate`, `publicKey`
and `sign`. The application can pass those functions from
`../ed25519/keys.ts`. `createDevice` and the readers return a `DeviceIdentity`
whose `device` can be passed directly to the record operation. The device ID is
the lowercase SHA-256 of the raw 32-byte public key.

Entity and Habits share the installation's `device.key`, which holds exactly
64 hex characters for the seed, without a line ending. Pass its text to
`readDeviceSeed`. Call `createDevice` explicitly when provisioning an
installation, then persist `identity.exportSeed()` before using the new key.
For Breeze's settings, use `readDeviceSettings` and `writeDeviceSettings`.
They use `sync_device_private_key` for the 64-byte `seed || public key` hex and
`sync_device_public_key` and `sync_device_key_id` for the other two fields.
The reader checks the embedded and separate public keys and the ID against the
derived key before returning a signer. A failed read returns an error.

Call `identity.release()` after the last signing operation, including when a
session is abandoned. It drops the internal seed reference and disables seed
export and signing, including through a previously captured `device.sign`.
The application controls copies of any exported seed or settings text.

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
