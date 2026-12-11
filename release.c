#include "wire.h"
#include "ziran_crypto.h"
#include "ziran_json.h"
#include "../text/ziran_text.h"
#include "zx/heap.h"

#include <stdio.h>
#include <stdlib.h>

enum { RELEASE_JSON_LIMIT = 65536, MESSAGE_CAPACITY = 4096 };

static int identifier_valid(ZxValue value) {
  if (value.type != ZX_STRING || !value.heap->length || value.heap->length > 63) {
    return 0;
  }
  for (size_t i = 0; i < value.heap->length; i++) {
    uint16_t code = value.heap->text[i];
    int alphanumeric = (code >= 'a' && code <= 'z') || (code >= '0' && code <= '9');
    if (!alphanumeric && (!i || (code != '.' && code != '_' && code != '-'))) {
      return 0;
    }
  }
  return 1;
}

static int version_valid(ZxValue value) {
  if (value.type != ZX_STRING) {
    return 0;
  }
  unsigned parts = 0, digits = 0;
  uint16_t first = 0;
  for (size_t i = 0; i < value.heap->length; i++) {
    uint16_t code = value.heap->text[i];
    if (code == '.') {
      if (!digits) {
        return 0;
      }
      parts++;
      digits = 0;
    } else {
      if (code < '0' || code > '9' || digits >= 9 || (digits && first == '0')) {
        return 0;
      }
      if (!digits) {
        first = code;
      }
      digits++;
    }
  }
  return parts == 2 && digits;
}

static int hash_valid(ZxValue value) {
  if (value.type != ZX_STRING || value.heap->length != 64) {
    return 0;
  }
  for (size_t i = 0; i < 64; i++) {
    uint16_t code = value.heap->text[i];
    if (!((code >= '0' && code <= '9') || (code >= 'a' && code <= 'f'))) {
      return 0;
    }
  }
  return 1;
}

static int compare_text(ZxValue left, ZxValue right) {
  size_t length =
      left.heap->length < right.heap->length ? left.heap->length : right.heap->length;
  for (size_t i = 0; i < length; i++) {
    if (left.heap->text[i] != right.heap->text[i]) {
      return left.heap->text[i] < right.heap->text[i] ? -1 : 1;
    }
  }
  return left.heap->length < right.heap->length   ? -1
         : left.heap->length > right.heap->length ? 1
                                                  : 0;
}

static ZxValue field(ZxRuntime *r, const ZxHeap *json, size_t at, const char *name,
                     size_t capacity) {
  unsigned char bytes[129];
  size_t size, position = zx_json_field_at(json, at, name);
  if (capacity > sizeof bytes || position == SIZE_MAX ||
      !zx_json_string_bytes(r, json, position, bytes, capacity, &size) || !size ||
      !zx_text_utf8_valid(bytes, size)) {
    return zx_utf8(r, "");
  }
  return zx_utf8_bytes(r, (const char *)bytes, size);
}

static int number_field(const ZxHeap *json, size_t at, const char *name) {
  double number;
  size_t end, position = zx_json_field_at(json, at, name);
  if (position == SIZE_MAX || !zx_json_number_at(json, position, &number, &end) ||
      !(number >= 0 && number <= 2147483647) || floor(number) != number) {
    return -1;
  }
  return (int)number;
}

typedef struct {
  char bytes[MESSAGE_CAPACITY];
  size_t length;
} ReleaseMessage;

static void append_bytes(ReleaseMessage *message, const char *bytes, size_t size) {
  if (size > sizeof message->bytes - message->length) {
    zx_error("Mesh release message exceeds its field bounds");
  }
  memcpy(message->bytes + message->length, bytes, size);
  message->length += size;
}

static void append_number(ReleaseMessage *message, int number) {
  char bytes[16];
  int size = snprintf(bytes, sizeof bytes, "%d\n", number);
  append_bytes(message, bytes, (size_t)size);
}

static void append_field(ZxRuntime *r, ReleaseMessage *message, ZxValue value) {
  size_t length;
  char *bytes = zx_to_utf8_bytes(r, value, &length);
  append_bytes(message, bytes, length);
  free(bytes);
  append_bytes(message, "\n", 1);
}

static ZxValue byte_array(ZxRuntime *r, const unsigned char *bytes, size_t size) {
  ZxValue array = zx_array(r, NULL, 0);
  for (size_t i = 0; i < size; i++) {
    zx_set(r, array, zx_number((double)i), zx_number(bytes[i]));
  }
  return array;
}

static ZxValue hex_array(ZxRuntime *r, ZxValue text) {
  if (text.type != ZX_STRING || !zx_hex_valid(text.heap->text, text.heap->length)) {
    return zx_void();
  }
  unsigned char bytes[64];
  size_t size = text.heap->length / 2;
  if (size > sizeof bytes || !zx_hex_decode(text.heap->text, bytes, size)) {
    return zx_void();
  }
  return byte_array(r, bytes, size);
}

static ZxValue release_object(ZxRuntime *r, const ZxValue *fields, int sequence,
                              int host, int module, int schema, int valid) {
  const char *names[] = {"appId",     "sequence",     "version",    "runtime",
                         "hostApi",   "moduleApi",    "dataSchema", "keyId",
                         "artifacts", "dependencies", "valid"};
  ZxValue empty = zx_utf8(r, "");
  ZxValue values[] = {valid ? fields[0] : empty,
                      zx_number(valid ? sequence : 0),
                      valid ? fields[1] : empty,
                      valid ? fields[2] : empty,
                      zx_number(valid ? host : 0),
                      zx_number(valid ? module : 0),
                      zx_number(valid ? schema : 0),
                      valid ? fields[3] : empty,
                      valid ? fields[5] : zx_array(r, NULL, 0),
                      valid ? fields[6] : zx_array(r, NULL, 0),
                      zx_boolean(valid)};
  return zx_mesh_object(r, names, values, sizeof values / sizeof *values);
}

static ZxValue parse_release(ZxRuntime *r, ZxValue self, const ZxValue *args,
                             size_t count) {
  (void)self;
  ZxValue fields[10];
  for (size_t i = 0; i < 10; i++) {
    fields[i] = zx_void();
  }
  ZxRoots roots = {r->roots, fields, 10};
  r->roots = &roots;
  int valid = 0, sequence = 0, host = 0, module = 0, schema = 0;
  if (count != 4 || args[0].type != ZX_STRING || args[1].type != ZX_STRING ||
      args[2].type != ZX_NUMBER || args[3].type != ZX_FUNCTION) {
    goto done;
  }
  const ZxHeap *json = args[0].heap;
  if (json->length < 2 || json->length > RELEASE_JSON_LIMIT || json->text[0] != '{') {
    goto done;
  }
  size_t size, end;
  char *encoded = zx_to_utf8_bytes(r, args[0], &size);
  free(encoded);
  if (size > RELEASE_JSON_LIMIT || !zx_json_span_end(json, 0, &end, 64, 1) ||
      zx_json_skip_space(json, end) != json->length || args[1].heap->length != 64) {
    goto done;
  }
  fields[0] = field(r, json, 0, "app_id", 64);
  fields[1] = field(r, json, 0, "version", 32);
  fields[2] = field(r, json, 0, "runtime", 32);
  fields[3] = field(r, json, 0, "key_id", 64);
  fields[4] = field(r, json, 0, "signature", 129);
  sequence = number_field(json, 0, "sequence");
  host = number_field(json, 0, "host_api");
  module = number_field(json, 0, "module_api");
  schema = number_field(json, 0, "data_schema");
  if (!identifier_valid(fields[0]) || !version_valid(fields[1]) ||
      !fields[2].heap->length || !identifier_valid(fields[3]) || sequence <= 0 ||
      host < 0 || module < 0 || schema < 0 || fields[4].heap->length != 128) {
    goto done;
  }
  size_t artifacts_at = zx_json_field_at(json, 0, "artifacts");
  size_t dependencies_at = zx_json_field_at(json, 0, "dependencies");
  int artifacts = zx_json_array_count(json, artifacts_at);
  int dependencies = zx_json_array_count(json, dependencies_at);
  if (artifacts < 1 || artifacts > 2 || dependencies < 0 || dependencies > 16) {
    goto done;
  }
  fields[5] = zx_array(r, NULL, 0);
  fields[6] = zx_array(r, NULL, 0);
  ReleaseMessage message = {{0}, 0};
  append_bytes(&message, "mesh-zib-release-v2\n", 20);
  append_field(r, &message, fields[0]);
  append_number(&message, sequence);
  append_field(r, &message, fields[1]);
  append_field(r, &message, fields[2]);
  append_number(&message, host);
  append_number(&message, module);
  append_number(&message, schema);
  append_field(r, &message, fields[3]);
  append_number(&message, artifacts);
  for (int i = 0; i < artifacts; i++) {
    size_t at = zx_json_element_at(json, artifacts_at, (size_t)i);
    ZxValue variant = field(r, json, at, "variant", 32);
    ZxValue hash = field(r, json, at, "sha256", 65);
    int entry_size = number_field(json, at, "size");
    if (!zx_mesh_text_is(variant, i ? "standalone" : "module") || !hash_valid(hash) ||
        entry_size < 8 || entry_size > args[2].number) {
      goto done;
    }
    const char *names[] = {"variant", "sha256", "size"};
    ZxValue values[] = {variant, hash, zx_number(entry_size)};
    zx_set(r, fields[5], zx_number(i), zx_mesh_object(r, names, values, 3));
    append_field(r, &message, variant);
    append_field(r, &message, hash);
    append_number(&message, entry_size);
  }
  append_number(&message, dependencies);
  for (int i = 0; i < dependencies; i++) {
    size_t at = zx_json_element_at(json, dependencies_at, (size_t)i);
    ZxValue id = field(r, json, at, "app_id", 64);
    ZxValue version = field(r, json, at, "version", 32);
    ZxValue hash = field(r, json, at, "sha256", 65);
    int entry_size = number_field(json, at, "size");
    ZxValue previous =
        i ? zx_mesh_field(r, fields[6].heap->items[i - 1], "appId") : zx_void();
    if (!identifier_valid(id) || !compare_text(id, fields[0]) ||
        !version_valid(version) || !hash_valid(hash) || entry_size < 8 ||
        entry_size > args[2].number || (i && compare_text(previous, id) >= 0)) {
      goto done;
    }
    const char *names[] = {"appId", "version", "sha256", "size"};
    ZxValue values[] = {id, version, hash, zx_number(entry_size)};
    zx_set(r, fields[6], zx_number(i), zx_mesh_object(r, names, values, 4));
    append_field(r, &message, id);
    append_field(r, &message, version);
    append_field(r, &message, hash);
    append_number(&message, entry_size);
  }
  fields[7] = hex_array(r, fields[4]);
  fields[8] = hex_array(r, args[1]);
  if (fields[7].type != ZX_ARRAY || fields[8].type != ZX_ARRAY) {
    goto done;
  }
  fields[9] = byte_array(r, (const unsigned char *)message.bytes, message.length);
  ZxValue inputs[] = {fields[7], fields[8], fields[9]};
  valid = zx_truth(zx_call(r, args[3], inputs, 3));
  if (!valid) {
    /* Preserve the two released signing domains, including the original slice. */
    ReleaseMessage legacy = {{0}, 0};
    append_bytes(&legacy, "daochi-zib-release-v2", 21);
    append_bytes(&legacy, message.bytes + 19, message.length - 19);
    fields[9] = byte_array(r, (const unsigned char *)legacy.bytes, legacy.length);
    inputs[2] = fields[9];
    valid = zx_truth(zx_call(r, args[3], inputs, 3));
  }
done:;
  ZxValue result = release_object(r, fields, sequence, host, module, schema, valid);
  r->roots = roots.parent;
  return result;
}

static ZxValue version(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)r;
  (void)self;
  return zx_boolean(n && version_valid(args[0]));
}

static ZxValue identifier(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)r;
  (void)self;
  return zx_boolean(n && identifier_valid(args[0]));
}

static ZxValue hash(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)r;
  (void)self;
  return zx_boolean(n && hash_valid(args[0]));
}

static ZxValue compare(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)r;
  (void)self;
  if (n != 2 || args[0].type != ZX_STRING || args[1].type != ZX_STRING) {
    zx_error("mesh.releaseCompare requires two strings");
  }
  return zx_number(compare_text(args[0], args[1]));
}

static ZxValue sha_matches(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)self;
  if (n != 2 || args[0].type != ZX_STRING || !hash_valid(args[1])) {
    return zx_boolean(0);
  }
  size_t size;
  char *bytes = zx_to_utf8_bytes(r, args[0], &size);
  ZxCryptoBytes input = {(const uint8_t *)bytes, size};
  unsigned char digest[32];
  char encoded[64];
  zx_crypto_digest(ZX_CRYPTO_SHA256, &input, 1, digest);
  free(bytes);
  zx_hex_encode(digest, encoded, sizeof digest);
  unsigned difference = 0;
  for (size_t i = 0; i < 64; i++) {
    difference |= (unsigned char)encoded[i] ^ args[1].heap->text[i];
  }
  return zx_boolean(!difference);
}

void zx_mesh_register_release(ZxRuntime *r) {
  zx_register_native(r, "mesh.releaseVersionValid", version);
  zx_register_native(r, "mesh.releaseIdentifierValid", identifier);
  zx_register_native(r, "mesh.releaseHashValid", hash);
  zx_register_native(r, "mesh.releaseCompare", compare);
  zx_register_native(r, "mesh.releaseSha256Matches", sha_matches);
  zx_register_native(r, "mesh.parseRelease", parse_release);
}
