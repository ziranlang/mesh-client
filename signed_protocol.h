#ifndef ZIRAN_MESH_SIGNED_PROTOCOL_H
#define ZIRAN_MESH_SIGNED_PROTOCOL_H
#include <stddef.h>
#include <stdint.h>

typedef enum { ZX_MESH_SIGNED_PROTOCOL_DAOCHI = 1 } ZxMeshSignedProtocol;

enum {
  ZX_MESH_WIRE_LOGIN_BODY_CAPACITY = 6144,
  ZX_MESH_WIRE_SIGNATURE_CAPACITY = 4841,
  ZX_MESH_WIRE_REGISTRATION_CAPACITY = 6144,
  ZX_MESH_WIRE_HEADER_CAPACITY = 8192
};

#define ZX_MESH_DAOCHI_LOGIN_SIGNATURE_HEADER "X-Daochi-Signature"
#define ZX_MESH_DAOCHI_USER_HEADER "X-Daochi-User"
#define ZX_MESH_DAOCHI_TRANSACTION_HEADER "X-Daochi-Tx"

/* Message/hex-output contract of existing Mesh signers. Return 1 and a
   NUL-terminated lowercase hex signature, or 0. Account: 4840 digits;
   Daochi Ed25519 device: 128 digits. Provider owns key validation. */
typedef int (*ZxMeshWireSigner)(void *, const unsigned char *, size_t, char *, size_t);

typedef struct {
  const char *account_id, *public_key_hex, *client_id;
} ZxMeshWireIdentity;

typedef struct {
  const char *account_id, *app_id, *device_key_id, *client_id;
  const char *public_key_hex, *nonce;
  int64_t now; /* server-adjusted Unix seconds; expiry is now + 300 */
} ZxMeshWireRegistration;

typedef struct {
  const char *account_id, *app_id, *device_key_id, *tx_id, *nonce;
  const char *method, *path;
  const unsigned char *body_sha256; /* exactly 32 precomputed digest bytes */
  int64_t expires_at;
} ZxMeshWireTransaction;

/* Explicit protocol, never inferred. NUL-terminated input strings. Inputs and
   outputs must not overlap. Return 1 on success, 0 on failure; writable output
   is empty on failure. Capacities include NUL. No I/O, crypto or key storage.
   Login nonce is the validated challenge's 64-hex nonce, preserving letter case.
   Hash the exact returned
   login body excluding NUL before calling login_signature. Caller supplies fresh
   nonce/tx_id values and validated account/device identities via its providers. */
int zx_mesh_wire_login_body(ZxMeshSignedProtocol, const ZxMeshWireIdentity *, char *,
                            size_t);
int zx_mesh_wire_login_signature(ZxMeshSignedProtocol, const unsigned char[32],
                                 const char *, ZxMeshWireSigner, void *, char *,
                                 size_t);
int zx_mesh_wire_registration(ZxMeshSignedProtocol, const ZxMeshWireRegistration *,
                              ZxMeshWireSigner, void *, char *, size_t);
int zx_mesh_wire_transaction(ZxMeshSignedProtocol, const ZxMeshWireTransaction *,
                             ZxMeshWireSigner, void *, ZxMeshWireSigner, void *, char *,
                             size_t);
#endif
