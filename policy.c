#include "wire.h"
#include "ziran_crypto.h"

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
}
