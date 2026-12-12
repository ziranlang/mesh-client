#include "wire.h"

static ZxValue member(ZxRuntime *r, ZxValue object, const char *name) {
  return zx_get(r, object, zx_utf8(r, name));
}

static ZxValue sign_message(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  ZxValue state = self.heap->items[0], sign = self.heap->items[1];
  ZxValue message = n ? args[0] : zx_void();
  ZxValue secret = state.heap->items[0];
  if (secret.type == ZX_VOID || !zx_truth(member(r, message, "length"))) {
    return zx_void();
  }
  ZxValue input[] = {secret, message};
  ZxValue result = zx_call(r, sign, input, 2);
  if (!zx_truth(member(r, result, "ok"))) {
    return zx_void();
  }
  ZxValue signature = member(r, result, "signature");
  return zx_mesh_hex(signature, MESH_MLDSA_SIGNATURE_HEX) ? signature : zx_void();
}

static ZxValue export_key(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)r;
  (void)args;
  (void)n;
  return self.heap->items[0].heap->items[0];
}

static ZxValue release_key(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)r;
  (void)args;
  (void)n;
  self.heap->items[0].heap->items[0] = zx_void();
  return zx_void();
}

static ZxValue open_device(ZxRuntime *r, ZxValue encoded_private, ZxValue provider,
                           ZxValue expected_public, ZxValue expected_id) {
  if (!zx_mesh_hex(encoded_private, MESH_MLDSA_PRIVATE_HEX)) {
    return zx_mesh_error(r, "format");
  }
  ZxValue held[] = {encoded_private, provider, expected_public, expected_id};
  ZxRoots root = {r->roots, held, sizeof held / sizeof *held};
  r->roots = &root;
  ZxValue derived = zx_call(r, member(r, provider, "publicKey"), &encoded_private, 1);
  r->roots = root.parent;
  if (!zx_truth(member(r, derived, "ok"))) {
    return derived;
  }
  ZxValue derived_key = member(r, derived, "publicKey");
  ZxValue key_id = zx_mesh_key_id(r, derived_key);
  if (key_id.type == ZX_VOID) {
    return zx_mesh_error(r, "key");
  }
  ZxValue public_key = zx_mesh_lowercase_key(r, derived_key);
  if ((expected_public.type != ZX_VOID &&
       zx_truth(
           zx_binary(r, 7, zx_mesh_lowercase_key(r, expected_public), public_key))) ||
      (expected_id.type != ZX_VOID && zx_truth(zx_binary(r, 7, expected_id, key_id)))) {
    return zx_mesh_error(r, "key");
  }
  ZxValue private_key = zx_mesh_lowercase_key(r, encoded_private);
  ZxValue state = zx_array(r, &private_key, 1);
  ZxValue signer[] = {state, member(r, provider, "sign")};
  const char *device_keys[] = {"keyId", "publicKey", "sign"};
  ZxValue device_values[] = {key_id, public_key,
                             zx_native_closure(r, sign_message, signer, 2)};
  const char *identity_keys[] = {"device", "exportPrivateKey", "release"};
  ZxValue identity_values[] = {zx_mesh_object(r, device_keys, device_values, 3),
                               zx_native_closure(r, export_key, &state, 1),
                               zx_native_closure(r, release_key, &state, 1)};
  return zx_mesh_result(r, 1, "identity",
                        zx_mesh_object(r, identity_keys, identity_values, 3));
}

ZxValue zx_mesh_create_device(ZxRuntime *r, ZxValue self, const ZxValue *args,
                              size_t n) {
  (void)self;
  ZxValue provider = n ? args[0] : zx_void();
  ZxValue generated = zx_call(r, member(r, provider, "generate"), NULL, 0);
  if (!zx_truth(member(r, generated, "ok"))) {
    return generated;
  }
  ZxValue keys = member(r, generated, "keys");
  return open_device(r, member(r, keys, "privateKey"), provider,
                     member(r, keys, "publicKey"), zx_void());
}

ZxValue zx_mesh_read_device_key(ZxRuntime *r, ZxValue self, const ZxValue *args,
                                size_t n) {
  (void)self;
  return open_device(r, n ? args[0] : zx_void(), n > 1 ? args[1] : zx_void(), zx_void(),
                     zx_void());
}

static ZxValue read_settings(ZxRuntime *r, ZxValue self, const ZxValue *args,
                             size_t n) {
  (void)self;
  ZxValue settings = n ? args[0] : zx_void();
  if (settings.type != ZX_OBJECT) {
    return zx_mesh_error(r, "format");
  }
  ZxValue secret = member(r, settings, "sync_device_mldsa44_private_key");
  ZxValue public_key = member(r, settings, "sync_device_mldsa44_public_key");
  ZxValue key_id = member(r, settings, "sync_device_mldsa44_key_id");
  if (!zx_mesh_hex(secret, MESH_MLDSA_PRIVATE_HEX) ||
      !zx_mesh_hex(public_key, MESH_MLDSA_PUBLIC_HEX) || !zx_mesh_hex(key_id, 64)) {
    return zx_mesh_error(r, "format");
  }
  return open_device(r, secret, n > 1 ? args[1] : zx_void(), public_key, key_id);
}

static ZxValue write_settings(ZxRuntime *r, ZxValue self, const ZxValue *args,
                              size_t n) {
  (void)self;
  ZxValue identity = n ? args[0] : zx_void();
  ZxValue encoded_private =
      zx_call(r, member(r, identity, "exportPrivateKey"), NULL, 0);
  if (encoded_private.type == ZX_VOID) {
    return encoded_private;
  }
  ZxValue device = member(r, identity, "device");
  ZxValue public_key = member(r, device, "publicKey");
  const char *keys[] = {"sync_device_mldsa44_private_key",
                        "sync_device_mldsa44_public_key", "sync_device_mldsa44_key_id"};
  ZxValue values[] = {encoded_private, public_key, member(r, device, "keyId")};
  return zx_mesh_object(r, keys, values, 3);
}

void zx_mesh_register_device(ZxRuntime *r) {
  zx_register_native(r, "mesh.createDevice", zx_mesh_create_device);
  zx_register_native(r, "mesh.readDevicePrivateKey", zx_mesh_read_device_key);
  zx_register_native(r, "mesh.readDeviceSettings", read_settings);
  zx_register_native(r, "mesh.writeDeviceSettings", write_settings);
}
