#include "wire.h"
#include "ziran_crypto.h"

enum { SEED_HEX = 64, SECRET_HEX = 128, SIGNATURE_HEX = 128 };

static ZxValue member(ZxRuntime *r, ZxValue object, const char *name) {
  return zx_get(r, object, zx_utf8(r, name));
}

static int hex(ZxValue text, size_t length) {
  if (text.type != ZX_STRING) {
    zx_error("bytes.isHex requires a string");
  }
  return text.heap->length == length && zx_hex_valid(text.heap->text, length);
}

static uint16_t fold(uint16_t unit) {
  return unit >= 'A' && unit <= 'Z' ? unit + ('a' - 'A') : unit;
}

static int folded_equal(ZxValue a, ZxValue b) {
  if (a.type != ZX_STRING || b.type != ZX_STRING) {
    zx_error("text.equalIgnoringCase requires a string");
  }
  if (a.heap->length != b.heap->length) {
    return 0;
  }
  for (size_t i = 0; i < a.heap->length; i++) {
    if (fold(a.heap->text[i]) != fold(b.heap->text[i])) {
      return 0;
    }
  }
  return 1;
}

static ZxValue lower_hex(ZxRuntime *r, const uint8_t *bytes, size_t count) {
  char text[2 * 64 + 1];
  zx_hex_encode(bytes, text, count);
  text[2 * count] = 0;
  return zx_utf8(r, text);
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
  return hex(signature, SIGNATURE_HEX) ? signature : zx_void();
}

static ZxValue export_seed(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)r;
  (void)args;
  (void)n;
  return self.heap->items[0].heap->items[0];
}

static ZxValue release_seed(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)r;
  (void)args;
  (void)n;
  self.heap->items[0].heap->items[0] = zx_void();
  return zx_void();
}

static ZxValue open_device(ZxRuntime *r, ZxValue seed, ZxValue provider,
                           ZxValue expected_public, ZxValue expected_id) {
  if (!hex(seed, SEED_HEX)) {
    return zx_mesh_error(r, "format");
  }
  ZxValue held[] = {seed, provider, expected_public, expected_id};
  ZxRoots root = {r->roots, held, sizeof held / sizeof *held};
  r->roots = &root;
  ZxValue derived = zx_call(r, member(r, provider, "publicKey"), &seed, 1);
  r->roots = root.parent;
  if (!zx_truth(member(r, derived, "ok"))) {
    return derived;
  }
  ZxValue derived_key = member(r, derived, "publicKey");
  if (!hex(derived_key, SEED_HEX)) {
    return zx_mesh_error(r, "key");
  }
  uint8_t public_bytes[32], digest[32], secret[32];
  zx_hex_decode(derived_key.heap->text, public_bytes, sizeof public_bytes);
  ZxCryptoBytes span = {public_bytes, sizeof public_bytes};
  zx_crypto_digest(ZX_CRYPTO_SHA256, &span, 1, digest);
  ZxValue public_key = lower_hex(r, public_bytes, sizeof public_bytes);
  ZxValue key_id = lower_hex(r, digest, sizeof digest);
  if ((expected_public.type != ZX_VOID && !folded_equal(expected_public, public_key)) ||
      (expected_id.type != ZX_VOID && zx_truth(zx_binary(r, 7, expected_id, key_id)))) {
    return zx_mesh_error(r, "key");
  }
  zx_hex_decode(seed.heap->text, secret, sizeof secret);
  ZxValue private_key = lower_hex(r, secret, sizeof secret);
  zx_crypto_clear(secret, sizeof secret);
  ZxValue state = zx_array(r, &private_key, 1);
  ZxValue signer[] = {state, member(r, provider, "sign")};
  const char *device_keys[] = {"keyId", "publicKey", "sign"};
  ZxValue device_values[] = {key_id, public_key,
                             zx_native_closure(r, sign_message, signer, 2)};
  const char *identity_keys[] = {"device", "exportSeed", "release"};
  ZxValue identity_values[] = {zx_mesh_object(r, device_keys, device_values, 3),
                               zx_native_closure(r, export_seed, &state, 1),
                               zx_native_closure(r, release_seed, &state, 1)};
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

ZxValue zx_mesh_read_device_seed(ZxRuntime *r, ZxValue self, const ZxValue *args,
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
  ZxValue secret = member(r, settings, "sync_device_private_key");
  ZxValue public_key = member(r, settings, "sync_device_public_key");
  ZxValue key_id = member(r, settings, "sync_device_key_id");
  if (secret.type != ZX_STRING || !hex(secret, SECRET_HEX) ||
      public_key.type != ZX_STRING || !hex(public_key, SEED_HEX) ||
      key_id.type != ZX_STRING || !hex(key_id, SEED_HEX)) {
    return zx_mesh_error(r, "format");
  }
  ZxValue tail = zx_string(r, secret.heap->text + SEED_HEX, SEED_HEX);
  if (!folded_equal(tail, public_key)) {
    return zx_mesh_error(r, "key");
  }
  return open_device(r, zx_string(r, secret.heap->text, SEED_HEX),
                     n > 1 ? args[1] : zx_void(), public_key, key_id);
}

static ZxValue write_settings(ZxRuntime *r, ZxValue self, const ZxValue *args,
                              size_t n) {
  (void)self;
  ZxValue identity = n ? args[0] : zx_void();
  ZxValue seed = zx_call(r, member(r, identity, "exportSeed"), NULL, 0);
  if (seed.type == ZX_VOID) {
    return seed;
  }
  ZxValue device = member(r, identity, "device");
  ZxValue public_key = member(r, device, "publicKey");
  const char *keys[] = {"sync_device_private_key", "sync_device_public_key",
                        "sync_device_key_id"};
  ZxValue values[] = {zx_binary(r, 0, seed, public_key), public_key,
                      member(r, device, "keyId")};
  return zx_mesh_object(r, keys, values, 3);
}

void zx_mesh_register_device(ZxRuntime *r) {
  zx_register_native(r, "mesh.createDevice", zx_mesh_create_device);
  zx_register_native(r, "mesh.readDeviceSeed", zx_mesh_read_device_seed);
  zx_register_native(r, "mesh.readDeviceSettings", read_settings);
  zx_register_native(r, "mesh.writeDeviceSettings", write_settings);
}
