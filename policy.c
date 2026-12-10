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

int zx_mesh_lower_hex(ZxValue text, size_t length) {
  if (text.type != ZX_STRING || text.heap->length != length) {
    return 0;
  }
  for (size_t i = 0; i < length; i++) {
    uint16_t c = text.heap->text[i];
    if (zx_hex_digit(c) < 0 || (c >= 'A' && c <= 'F')) {
      return 0;
    }
  }
  return 1;
}

static int identifier_units(const uint16_t *units, size_t length, double minimum,
                            double maximum) {
  if ((double)length < minimum || (double)length > maximum) {
    return 0;
  }
  for (size_t i = 0; i < length; i++) {
    uint16_t c = units[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
          c == '.' || c == ':' || c == '-' || c == '_')) {
      return 0;
    }
  }
  return 1;
}

int zx_mesh_identifier(ZxValue text, double minimum, double maximum) {
  return text.type == ZX_STRING &&
         identifier_units(text.heap->text, text.heap->length, minimum, maximum);
}

static int collection_visibility(const uint16_t *text, size_t length) {
  return (length == 7 && zx_mesh_match(text, length, "private")) ||
         (length == 6 && zx_mesh_match(text, length, "shared")) ||
         (length == 7 && zx_mesh_match(text, length, "friends")) ||
         (length == 6 && zx_mesh_match(text, length, "public"));
}

static int collection_version(const uint16_t *text, size_t length) {
  if (length < 2 || length > 5 || text[0] != 'v' || text[1] < '1' || text[1] > '9') {
    return 0;
  }
  for (size_t i = 2; i < length; i++) {
    if (text[i] < '0' || text[i] > '9') {
      return 0;
    }
  }
  return 1;
}

int zx_mesh_collection(ZxValue text) {
  if (text.type != ZX_STRING || text.heap->length < 9 || text.heap->length > 64) {
    return 0;
  }
  const uint16_t *units = text.heap->text;
  size_t length = text.heap->length;
  if (zx_mesh_match(units, length, "account.") ||
      zx_mesh_match(units, length, "private.inbe.v1.")) {
    return 0;
  }
  size_t component = 0, start = 0;
  for (size_t cursor = 0; cursor <= length; cursor++) {
    if (cursor < length && units[cursor] != '.') {
      continue;
    }
    const uint16_t *segment = units + start;
    size_t size = cursor - start;
    if (!identifier_units(segment, size, 1, 64) ||
        (component == 0 && !collection_visibility(segment, size)) ||
        (component == 2 && !collection_version(segment, size))) {
      return 0;
    }
    component++;
    start = cursor + 1;
  }
  return component >= 4;
}

static ZxValue lower_hex_value(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)r;
  (void)self;
  return zx_boolean(n >= 2 && a[0].type == ZX_STRING && a[1].type == ZX_NUMBER &&
                    (double)a[0].heap->length == a[1].number &&
                    zx_mesh_lower_hex(a[0], a[0].heap->length));
}

static ZxValue identifier_value(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                size_t n) {
  (void)r;
  (void)self;
  return zx_boolean(n >= 3 && a[1].type == ZX_NUMBER && a[2].type == ZX_NUMBER &&
                    zx_mesh_identifier(a[0], a[1].number, a[2].number));
}

static ZxValue collection_value(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                size_t n) {
  (void)r;
  (void)self;
  return zx_boolean(n && zx_mesh_collection(a[0]));
}

void zx_mesh_register_policy(ZxRuntime *r) {
  zx_register_native(r, "mesh.lowerHex", lower_hex_value);
  zx_register_native(r, "mesh.identifier", identifier_value);
  zx_register_native(r, "mesh.collection", collection_value);
  zx_register_native(r, "mesh.validPasswordText", valid_password);
  zx_register_native(r, "mesh.newBackupPassword", new_password);
  zx_register_native(r, "mesh.deriveEntityMasterKey", entity_master);
  zx_register_native(r, "mesh.deriveEntityRecordKeyFromMaster", entity_record);
  zx_register_native(r, "mesh.deriveAppKey", app_key);
  zx_register_native(r, "mesh.deriveDeviceSeed", device_seed);
}
