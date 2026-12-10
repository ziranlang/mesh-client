#include "wire.h"
#include "ziran_crypto.h"

static int lower_case(uint16_t code) {
  if ((code >= 97 && code <= 122) || (code >= 223 && code <= 255 && code != 247)) {
    return 1;
  }
  if ((code >= 256 && code <= 311) || (code >= 330 && code <= 375) ||
      (code >= 1120 && code <= 1153) || (code >= 1162 && code <= 1215)) {
    return code % 2 == 1;
  }
  if ((code >= 313 && code <= 328) || (code >= 377 && code <= 382)) {
    return code % 2 == 0;
  }
  return code == 312 || code == 383 || (code >= 940 && code <= 974) ||
         (code >= 1072 && code <= 1119) || (code >= 1377 && code <= 1415) ||
         (code >= 65345 && code <= 65370);
}

static int decimal_digit(uint16_t code) {
  return (code >= 48 && code <= 57) || (code >= 1632 && code <= 1641) ||
         (code >= 1776 && code <= 1785) || (code >= 2406 && code <= 2415) ||
         (code >= 3664 && code <= 3673) || (code >= 65296 && code <= 65305);
}

// Apply the released creation policy only when making a new backup.
int zx_mesh_password(ZxValue text, int creating) {
  if (text.type != ZX_STRING || !text.heap->length || text.heap->length > 511) {
    return 0;
  }
  const uint16_t *units = text.heap->text;
  size_t size = text.heap->length, bytes = 0, count = 0;
  int digit = 0, lower = 0;
  for (size_t i = 0; i < size; i++, count++) {
    uint16_t code = units[i];
    if (code >= 0xd800 && code <= 0xdbff) {
      if (++i >= size || units[i] < 0xdc00 || units[i] > 0xdfff) {
        return 0;
      }
      bytes += 4;
    } else {
      if (code >= 0xdc00 && code <= 0xdfff) {
        return 0;
      }
      bytes += code < 0x80 ? 1 : code < 0x800 ? 2 : 3;
      digit = digit || decimal_digit(code);
      lower = lower || lower_case(code);
    }
    if (bytes > 511) {
      return 0;
    }
  }
  return !creating || (count >= 8 && digit && lower);
}

static ZxValue valid_password(ZxRuntime *r, ZxValue self, const ZxValue *args,
                              size_t n) {
  (void)r;
  (void)self;
  return zx_boolean(n && zx_mesh_password(args[0], 0));
}

static ZxValue new_password(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)r;
  (void)self;
  return zx_boolean(n && zx_mesh_password(args[0], 1));
}

static int label(ZxValue value, size_t limit) {
  if (value.type != ZX_STRING || !value.heap->length || value.heap->length > limit) {
    return 0;
  }
  for (size_t i = 0; i < value.heap->length; i++) {
    uint16_t code = value.heap->text[i];
    if (!((code >= 'a' && code <= 'z') || (code >= '0' && code <= '9') || code == '-' ||
          code == '.' || code == '_')) {
      return 0;
    }
  }
  return 1;
}

static size_t append_label(char *info, size_t offset, ZxValue value) {
  for (size_t i = 0; i < value.heap->length; i++) {
    info[offset++] = (char)value.heap->text[i];
  }
  return offset;
}

static ZxValue derive_key(ZxRuntime *r, ZxValue value, const char *salt,
                          const char *info, size_t info_size) {
  uint8_t seed[32], key[32];
  if (!zx_mesh_read_bytes(value, seed, sizeof seed)) {
    zx_crypto_clear(seed, sizeof seed);
    return zx_void();
  }
  zx_crypto_hkdf_sha256((ZxCryptoBytes){seed, sizeof seed},
                        (ZxCryptoBytes){(const uint8_t *)salt, strlen(salt)},
                        (ZxCryptoBytes){(const uint8_t *)info, info_size}, key,
                        sizeof key);
  ZxValue values[32];
  for (size_t i = 0; i < sizeof key; i++) {
    values[i] = zx_number(key[i]);
  }
  zx_crypto_clear(seed, sizeof seed);
  zx_crypto_clear(key, sizeof key);
  ZxValue result = zx_array(r, values, sizeof key);
  zx_crypto_clear(values, sizeof values);
  return result;
}

static const char seed_salt[] = "mesh-master-seed-v1";

static ZxValue entity_master(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  static const char info[] = "mesh-entity-master-v1";
  return n ? derive_key(r, a[0], seed_salt, info, sizeof info - 1) : zx_void();
}

static ZxValue entity_record(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  char info[sizeof "records/" - 1 + 48] = "records/";
  return n >= 2 && label(a[1], 48)
             ? derive_key(r, a[0], "mesh-entity-v2", info,
                          append_label(info, sizeof "records/" - 1, a[1]))
             : zx_void();
}

static ZxValue app_key(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  if (n < 3 || !label(a[1], 64) || !label(a[2], 64)) {
    return zx_void();
  }
  char info[sizeof "mesh-app-v1/" - 1 + 64 + 1 + 64] = "mesh-app-v1/";
  size_t size = append_label(info, sizeof "mesh-app-v1/" - 1, a[1]);
  info[size++] = '/';
  size = append_label(info, size, a[2]);
  return derive_key(r, a[0], seed_salt, info, size);
}

static ZxValue device_seed(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  char info[sizeof "mesh-device-v1/" - 1 + 64] = "mesh-device-v1/";
  return n >= 2 && label(a[1], 64)
             ? derive_key(r, a[0], seed_salt, info,
                          append_label(info, sizeof "mesh-device-v1/" - 1, a[1]))
             : zx_void();
}

void zx_mesh_register_policy(ZxRuntime *r) {
  zx_register_native(r, "mesh.validPasswordText", valid_password);
  zx_register_native(r, "mesh.newBackupPassword", new_password);
  zx_register_native(r, "mesh.deriveEntityMasterKey", entity_master);
  zx_register_native(r, "mesh.deriveEntityRecordKeyFromMaster", entity_record);
  zx_register_native(r, "mesh.deriveAppKey", app_key);
  zx_register_native(r, "mesh.deriveDeviceSeed", device_seed);
}
