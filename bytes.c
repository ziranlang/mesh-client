#include "wire.h"
#include "zx/heap.h"
#include "../text/ziran_text.h"

#include <stdlib.h>

int zx_mesh_utf8_valid(const unsigned char *bytes, size_t length) {
  return zx_text_utf8_valid(bytes, length);
}

double zx_mesh_byte_length(ZxValue value) {
  if (value.type != ZX_STRING) {
    zx_error("text.byteLength requires a string");
  }
  const ZxHeap *text = value.heap;
  double length = 0;
  for (size_t at = 0; at < text->length; at++) {
    unsigned unit = text->text[at];
    if (unit < 0x80) {
      length++;
    } else if (unit < 0x800) {
      length += 2;
    } else if (unit >= 0xd800 && unit <= 0xdbff && at + 1 < text->length &&
               text->text[at + 1] >= 0xdc00 && text->text[at + 1] <= 0xdfff) {
      length += 4;
      at++;
    } else {
      length += 3;
    }
  }
  return length;
}

ZxValue zx_mesh_encode_hex(ZxRuntime *r, ZxValue bytes) {
  if (bytes.type != ZX_ARRAY) {
    zx_error("bytes.encodeHex requires an array");
  }
  size_t count = bytes.heap->length;
  if (!zx_mesh_read_bytes(bytes, NULL, count)) {
    return zx_utf8(r, "");
  }
  if (count > SIZE_MAX / 2) {
    zx_error("heap allocation size overflow");
  }
  ZxValue text = zx_heap_value(r, ZX_STRING, count * 2);
  for (size_t i = 0; i < count; i++) {
    char pair[2];
    zx_hex_encode_byte((unsigned)bytes.heap->items[i].number, pair);
    text.heap->text[2 * i] = pair[0];
    text.heap->text[2 * i + 1] = pair[1];
  }
  return text;
}

ZxValue zx_mesh_encode_base64url(ZxRuntime *r, ZxValue bytes) {
  if (bytes.type != ZX_ARRAY) {
    zx_error("bytes.encodeBase64Url requires an array");
  }
  size_t count = bytes.heap->length;
  if (!zx_mesh_read_bytes(bytes, NULL, count)) {
    return zx_void();
  }
  size_t groups = count / 3, tail = count % 3;
  size_t tail_length = tail ? tail + 1 : 0;
  if (groups > (SIZE_MAX - tail_length) / 4) {
    zx_error("heap allocation size overflow");
  }
  ZxValue text = zx_heap_value(r, ZX_STRING, groups * 4 + tail_length);
  size_t out = 0;
  for (size_t i = 0; i < count; i += 3) {
    unsigned group = count - i < 3 ? (unsigned)(count - i) : 3;
    unsigned a = (unsigned)bytes.heap->items[i].number;
    unsigned b = group > 1 ? (unsigned)bytes.heap->items[i + 1].number : 0;
    unsigned c = group > 2 ? (unsigned)bytes.heap->items[i + 2].number : 0;
    char encoded[4];
    unsigned length = zx_base64url_encode_group(a, b, c, group, encoded);
    for (unsigned j = 0; j < length; j++) {
      text.heap->text[out++] = encoded[j];
    }
  }
  return text;
}

// Two hex signatures exceed the 8 KiB HTTP field limit. The Mesh binary
// codec accepts padded Base64URL. Only the transport encoding changes.
ZxValue zx_mesh_signature_field(ZxRuntime *r, ZxValue signature) {
  uint8_t bytes[MESH_MLDSA_SIGNATURE_HEX / 2];
  if (signature.type != ZX_STRING || signature.heap->length != sizeof bytes * 2 ||
      !zx_hex_decode(signature.heap->text, bytes, sizeof bytes)) {
    return zx_void();
  }
  char encoded[4 * ((sizeof bytes + 2) / 3)];
  size_t used = 0;
  for (size_t i = 0; i < sizeof bytes; i += 3) {
    unsigned count = sizeof bytes - i < 3 ? (unsigned)(sizeof bytes - i) : 3;
    unsigned b = count > 1 ? bytes[i + 1] : 0;
    unsigned c = count > 2 ? bytes[i + 2] : 0;
    used += zx_base64url_encode_group(bytes[i], b, c, count, encoded + used);
  }
  while (used < sizeof encoded) {
    encoded[used++] = '=';
  }
  return zx_utf8_bytes(r, encoded, used);
}

ZxValue zx_mesh_decode_base64url(ZxRuntime *r, ZxValue text, double maximum) {
  if (text.type != ZX_STRING) {
    zx_error("bytes.decodeBase64Url requires a string");
  }
  size_t length = text.heap->length;
  if (!zx_base64url_length_valid((double)length, maximum)) {
    return zx_void();
  }
  size_t count = length / 4 * 3 + length % 4 * 3 / 4;
  ZxValue bytes = zx_heap_value(r, ZX_ARRAY, count);
  unsigned accumulator = 0, bits = 0;
  size_t out = 0;
  for (size_t i = 0; i < length; i++) {
    unsigned byte;
    int status =
        zx_base64url_decode_digit(text.heap->text[i], &accumulator, &bits, &byte);
    if (status < 0) {
      return zx_void();
    }
    if (status) {
      bytes.heap->items[out++] = zx_number(byte);
    }
  }
  return accumulator ? zx_void() : bytes;
}

ZxValue zx_mesh_encode_utf8(ZxRuntime *r, ZxValue text) {
  if (text.type != ZX_STRING) {
    zx_error("text.encodeUtf8 requires a string");
  }
  size_t length;
  char *data = zx_to_utf8_bytes(r, text, &length);
  ZxValue bytes = zx_heap_value(r, ZX_ARRAY, length);
  for (size_t i = 0; i < length; i++) {
    bytes.heap->items[i] = zx_number((unsigned char)data[i]);
  }
  free(data);
  return bytes;
}
