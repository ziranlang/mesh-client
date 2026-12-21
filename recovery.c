#include "wire.h"
#include "ziran_crypto.h"
#include "../text/ziran_text.h"

#include <stdlib.h>

static const char context_label[] = "self_context=";

enum { CONTEXT_MAX = 127 };

static char *encode_context(ZxRuntime *r, ZxValue context, size_t *size) {
  if (context.type != ZX_STRING || context.heap->length > CONTEXT_MAX) {
    return NULL;
  }
  const uint16_t *text = context.heap->text;
  size_t length = context.heap->length;
  for (size_t i = 0; i < length; i++) {
    uint16_t c = text[i];
    if (c < 32 || c == 127 || (c >= 0xdc00 && c <= 0xdfff)) {
      return NULL;
    }
    if (c >= 0xd800 && c <= 0xdbff) {
      if (++i >= length || text[i] < 0xdc00 || text[i] > 0xdfff) {
        return NULL;
      }
    }
  }
  char *bytes = zx_to_utf8_bytes(r, context, size);
  if (*size > CONTEXT_MAX) {
    free(bytes);
    return NULL;
  }
  return bytes;
}

ZxValue zx_mesh_write_recovery(ZxRuntime *r, ZxValue recovery) {
  size_t context_size;
  char *context =
      encode_context(r, zx_mesh_field(r, recovery, "context"), &context_size);
  if (!context) {
    return zx_void();
  }
  ZxValue text = zx_mesh_write_keys(r, zx_mesh_field(r, recovery, "keys"));
  if (text.type == ZX_STRING && context_size) {
    char suffix[sizeof context_label - 1 + CONTEXT_MAX * 2 + 1];
    size_t start = sizeof context_label - 1;
    memcpy(suffix, context_label, start);
    zx_hex_encode((const uint8_t *)context, suffix + start, context_size);
    size_t end = start + context_size * 2;
    suffix[end++] = '\n';
    text = zx_binary(r, 0, text, zx_utf8_bytes(r, suffix, end));
  }
  zx_crypto_clear(context, context_size);
  free(context);
  return text;
}

static ZxValue decoded_context(ZxRuntime *r, const uint16_t *hex, size_t size) {
  if (size && hex[size - 1] == '\n') {
    size--;
  }
  if (size && hex[size - 1] == '\r') {
    size--;
  }
  uint8_t bytes[CONTEXT_MAX];
  size_t length = size / 2;
  if (!size || size % 2 || length > sizeof bytes ||
      !zx_hex_decode(hex, bytes, length) || !zx_text_utf8_valid(bytes, length)) {
    return zx_void();
  }
  ZxValue context = zx_utf8_bytes(r, (const char *)bytes, length);
  char *checked = encode_context(r, context, &length);
  if (!checked) {
    return zx_void();
  }
  free(checked);
  return context;
}

ZxValue zx_mesh_read_recovery(ZxRuntime *r, ZxValue input, ZxValue provider) {
  if (!zx_mesh_usable_document(r, input)) {
    return zx_mesh_error(r, "format");
  }
  const uint16_t *text = input.heap->text;
  size_t size = input.heap->length;
  size_t label_size = sizeof context_label - 1;
  ZxValue context = zx_utf8(r, "");
  for (size_t at = 0; at + label_size <= size; at++) {
    if (!zx_mesh_match(text + at, size - at, context_label)) {
      continue;
    }
    if (!at || text[at - 1] != '\n') {
      return zx_mesh_error(r, "format");
    }
    context = decoded_context(r, text + at + label_size, size - at - label_size);
    if (context.type == ZX_VOID) {
      return zx_mesh_error(r, "format");
    }
    input = zx_string(r, text, at);
    break;
  }
  ZxRoots roots = {r->roots, &context, 1};
  r->roots = &roots;
  ZxValue parsed = zx_mesh_read_keys(r, input, provider);
  r->roots = roots.parent;
  if (!zx_truth(zx_mesh_field(r, parsed, "ok"))) {
    return parsed;
  }
  const char *fields[] = {"keys", "context"};
  ZxValue values[] = {zx_mesh_field(r, parsed, "keys"), context};
  return zx_mesh_result(r, 1, "recovery", zx_mesh_object(r, fields, values, 2));
}

static ZxValue read_recovery(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return n >= 2 ? zx_mesh_read_recovery(r, a[0], a[1]) : zx_mesh_error(r, "format");
}

static ZxValue write_recovery(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return n ? zx_mesh_write_recovery(r, a[0]) : zx_void();
}

void zx_mesh_register_recovery(ZxRuntime *r) {
  zx_register_native(r, "mesh.readRecovery", read_recovery);
  zx_register_native(r, "mesh.writeRecovery", write_recovery);
}
