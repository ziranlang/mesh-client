#ifndef ZIRAN_MESH_RECORD_WIRE_H
#define ZIRAN_MESH_RECORD_WIRE_H
#include "../bytes/ziran_bytes.h"
#include <stdio.h>
#include <string.h>

enum { ZX_MESH_RECORD_AAD_CAPACITY = 1024, ZX_MESH_RECORD_PLAIN_MAX = 8388608 };

typedef struct {
  const char *account_id, *app_id, *collection, *id, *schema;
} ZxMeshRecordMetadata;

/* Pure daochi-record-v1 serialization. No encryption, key selection or entropy.
   All strings are NUL-terminated; buffers must not overlap. Returns exact byte
   length excluding NUL, or 0 on invalid input/short output. NULL output with
   zero capacity measures required length; allocate length+1 to serialize.
   Writable output is empty on failure. Raw envelope input is the established
   provider's sealed ciphertext INCLUDING its 16-byte tag and fresh 24-byte nonce. */
typedef struct {
  char *out;
  size_t capacity, length;
} ZxMeshRecordWriter;

static inline int zx_mesh_record_wire_label(const char *s, size_t max) {
  if (!s || !s[0]) {
    return 0;
  }
  for (size_t i = 0; i <= max; i++) {
    unsigned c = (unsigned char)s[i];
    if (!c) {
      return 1;
    }
    if (i == max ||
        !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
          c == '-' || c == '.' || c == ':' || c == '_')) {
      return 0;
    }
  }
  return 0;
}

static inline void zx_mesh_record_wire_write(ZxMeshRecordWriter *w, const char *s,
                                             size_t n) {
  if (w->out && w->length < w->capacity && n < w->capacity - w->length) {
    memcpy(w->out + w->length, s, n);
  }
  w->length += n;
}

static inline void zx_mesh_record_wire_text(ZxMeshRecordWriter *w, const char *s) {
  zx_mesh_record_wire_write(w, s, strlen(s));
}

static inline size_t zx_mesh_record_wire_finish(ZxMeshRecordWriter *w) {
  if (!w->out) {
    return w->capacity == 0 ? w->length : 0;
  }
  if (!w->capacity) {
    return 0;
  }
  if (w->length >= w->capacity) {
    w->out[0] = 0;
    return 0;
  }
  w->out[w->length] = 0;
  return w->length;
}

static inline size_t zx_mesh_record_v1_aad(const ZxMeshRecordMetadata *m, char *out,
                                           size_t capacity) {
  if (out && capacity) {
    out[0] = 0;
  }
  if (!m || !m->account_id || strlen(m->account_id) != 64 ||
      !zx_mesh_record_wire_label(m->app_id, 64) ||
      !zx_mesh_record_wire_label(m->collection, 128) ||
      !zx_mesh_record_wire_label(m->id, 256) ||
      !zx_mesh_record_wire_label(m->schema, 128)) {
    return 0;
  }
  for (size_t i = 0; i < 64; i++) {
    char c = m->account_id[i];
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
      return 0;
    }
  }
  char aad[ZX_MESH_RECORD_AAD_CAPACITY];
  int n = snprintf(aad, sizeof aad,
                   "{\"account_id\":\"%s\",\"app_id\":\"%s\",\"collection\":\"%s\","
                   "\"id\":\"%s\",\"schema\":\"%s\"}",
                   m->account_id, m->app_id, m->collection, m->id, m->schema);
  if (n <= 0 || (size_t)n >= sizeof aad) {
    return 0;
  }
  ZxMeshRecordWriter w = {out, capacity, 0};
  zx_mesh_record_wire_write(&w, aad, (size_t)n);
  return zx_mesh_record_wire_finish(&w);
}

static inline void zx_mesh_record_wire_base64(ZxMeshRecordWriter *w,
                                              const unsigned char *bytes, size_t n) {
  for (size_t i = 0; i < n; i += 3) {
    unsigned count = n - i < 3 ? (unsigned)(n - i) : 3;
    char group[4];
    unsigned used =
        zx_base64url_encode_group(bytes[i], count > 1 ? bytes[i + 1] : 0,
                                  count > 2 ? bytes[i + 2] : 0, count, group);
    zx_mesh_record_wire_write(w, group, used);
  }
}

static inline int zx_mesh_record_wire_begin(ZxMeshRecordWriter *w,
                                            const ZxMeshRecordMetadata *m,
                                            const char *key) {
  if (w->out && w->capacity) {
    w->out[0] = 0;
  }
  char aad[ZX_MESH_RECORD_AAD_CAPACITY];
  size_t n = zx_mesh_record_v1_aad(m, aad, sizeof aad);
  if (!n || !zx_mesh_record_wire_label(key, 128)) {
    return 0;
  }
  zx_mesh_record_wire_text(w, "{\"aad\":");
  zx_mesh_record_wire_write(w, aad, n);
  zx_mesh_record_wire_text(w, ",\"alg\":\"xchacha20poly1305\",\"ciphertext\":\"");
  return 1;
}

static inline void zx_mesh_record_wire_key(ZxMeshRecordWriter *w, const char *key) {
  zx_mesh_record_wire_text(w, "\",\"key_id\":\"");
  zx_mesh_record_wire_text(w, key);
  zx_mesh_record_wire_text(w, "\",\"nonce\":\"");
}

static inline void zx_mesh_record_wire_end(ZxMeshRecordWriter *w) {
  zx_mesh_record_wire_text(w, "\",\"profile\":\"daochi-record-v1\"}");
}

static inline size_t
zx_mesh_record_v1_envelope(const ZxMeshRecordMetadata *m, const char *key,
                           const unsigned char nonce[24], const unsigned char *sealed,
                           size_t sealed_size, char *out, size_t capacity) {
  if (out && capacity) {
    out[0] = 0;
  }
  if (!nonce || !sealed || sealed_size < 16 ||
      sealed_size > ZX_MESH_RECORD_PLAIN_MAX + 16) {
    return 0;
  }
  ZxMeshRecordWriter w = {out, capacity, 0};
  if (!zx_mesh_record_wire_begin(&w, m, key)) {
    return 0;
  }
  zx_mesh_record_wire_base64(&w, sealed, sealed_size);
  zx_mesh_record_wire_key(&w, key);
  zx_mesh_record_wire_base64(&w, nonce, 24);
  zx_mesh_record_wire_end(&w);
  return zx_mesh_record_wire_finish(&w);
}

/* Adapter entry for callers already using the SDK Base64url encoder. Canonical
   unpadded strings only; this validates syntax/length, not authentication. */
static inline size_t zx_mesh_record_wire_encoded_size(const char *s) {
  if (!s) {
    return 0;
  }
  size_t n = 0;
  while (s[n] && n <= 11184832) {
    if (zx_base64url_digit((unsigned char)s[n]) < 0) {
      return 0;
    }
    n++;
  }
  if (!n || n > 11184832 || n % 4 == 1) {
    return 0;
  }
  int last = zx_base64url_digit((unsigned char)s[n - 1]);
  if ((n % 4 == 2 && (last & 15)) || (n % 4 == 3 && (last & 3))) {
    return 0;
  }
  return n / 4 * 3 + (n % 4 ? n % 4 - 1 : 0);
}

static inline size_t zx_mesh_record_v1_encoded(const ZxMeshRecordMetadata *m,
                                               const char *key, const char *nonce,
                                               const char *sealed, char *out,
                                               size_t capacity) {
  if (out && capacity) {
    out[0] = 0;
  }
  size_t n = zx_mesh_record_wire_encoded_size(sealed);
  if (zx_mesh_record_wire_encoded_size(nonce) != 24 || n < 16 ||
      n > ZX_MESH_RECORD_PLAIN_MAX + 16) {
    return 0;
  }
  ZxMeshRecordWriter w = {out, capacity, 0};
  if (!zx_mesh_record_wire_begin(&w, m, key)) {
    return 0;
  }
  zx_mesh_record_wire_text(&w, sealed);
  zx_mesh_record_wire_key(&w, key);
  zx_mesh_record_wire_text(&w, nonce);
  zx_mesh_record_wire_end(&w);
  return zx_mesh_record_wire_finish(&w);
}
#endif
