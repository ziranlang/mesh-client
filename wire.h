#ifndef ZIRAN_MESH_WIRE_H
#define ZIRAN_MESH_WIRE_H

#include "zx/runtime.h"
#include "../bytes/ziran_bytes.h"
#include "ziran_json.h"
#include <math.h>
#include <string.h>

enum {
  MESH_MLDSA_PUBLIC_HEX = 1312 * 2,
  MESH_MLDSA_PRIVATE_HEX = 2560 * 2,
  MESH_MLDSA_SIGNATURE_HEX = 2420 * 2,
  MESH_REGISTRATION_MESSAGE_MAX = 4096,
  MESH_REGISTRATION_BODY_MAX = 9216,
  MESH_REGISTRATION_REPLY_MAX = 4096
};

ZxValue zx_mesh_key_id(ZxRuntime *, ZxValue);
ZxValue zx_mesh_lowercase_key(ZxRuntime *, ZxValue);
ZxValue zx_mesh_signature_field(ZxRuntime *, ZxValue);

static inline ZxValue zx_mesh_field(ZxRuntime *r, ZxValue object, const char *name) {
  return (object.type == ZX_OBJECT || object.type == ZX_USERDATA)
             ? zx_get(r, object, zx_utf8(r, name))
             : zx_void();
}

static inline ZxValue zx_mesh_object(ZxRuntime *r, const char *const *names,
                                     const ZxValue *values, size_t count) {
  ZxValue keys[count];
  for (size_t i = 0; i < count; i++) {
    keys[i] = zx_utf8(r, names[i]);
  }
  return zx_object(r, keys, values, count);
}

static inline ZxValue zx_mesh_result(ZxRuntime *r, int ok, const char *name,
                                     ZxValue value) {
  const char *keys[] = {"ok", name};
  ZxValue values[] = {zx_boolean(ok), value};
  return zx_mesh_object(r, keys, values, 2);
}

static inline ZxValue zx_mesh_error(ZxRuntime *r, const char *error) {
  return zx_mesh_result(r, 0, "error", zx_utf8(r, error));
}

static inline int zx_mesh_hex(ZxValue text, size_t length) {
  return text.type == ZX_STRING && text.heap->length == length &&
         zx_hex_valid(text.heap->text, length);
}

static inline int zx_mesh_match(const uint16_t *text, size_t length,
                                const char *prefix) {
  for (size_t i = 0; prefix[i]; i++) {
    if (i == length || text[i] != (unsigned char)prefix[i]) {
      return 0;
    }
  }
  return 1;
}

static inline uint16_t zx_mesh_lower(uint16_t code) {
  return code >= 'A' && code <= 'F' ? code + ('a' - 'A') : code;
}

static inline int zx_mesh_text_is(ZxValue value, const char *text) {
  return value.type == ZX_STRING && value.heap->length == strlen(text) &&
         zx_mesh_match(value.heap->text, value.heap->length, text);
}

static inline int zx_mesh_read_bytes(ZxValue value, uint8_t *bytes, size_t count) {
  if (value.type != ZX_ARRAY || value.heap->length != count) {
    return 0;
  }
  for (size_t i = 0; i < count; i++) {
    ZxValue byte = value.heap->items[i];
    if (byte.type != ZX_NUMBER || !(byte.number >= 0 && byte.number <= 255) ||
        floor(byte.number) != byte.number) {
      return 0;
    }
    if (bytes) {
      bytes[i] = (uint8_t)byte.number;
    }
  }
  return 1;
}

static inline int zx_mesh_json_complete(const ZxHeap *text) {
  size_t end;
  return zx_json_span_end(text, 0, &end, 64, 1) &&
         zx_json_skip_space(text, end) == text->length;
}

static inline double zx_mesh_json_unsigned(const ZxHeap *text, const char *name) {
  size_t at = zx_json_field_at(text, 0, name), end;
  double number;
  return at != SIZE_MAX && zx_json_number_at(text, at, &number, &end) && number >= 0 &&
                 number <= 9007199254740991.0
             ? trunc(number)
             : -1;
}

static inline int zx_mesh_live_bearer(ZxRuntime *r, ZxValue session, ZxValue now) {
  ZxValue token = zx_mesh_field(r, session, "token");
  ZxValue expiry = zx_mesh_field(r, session, "expiresAt");
  return token.type == ZX_STRING && token.heap->length && expiry.type == ZX_NUMBER &&
         now.type == ZX_NUMBER && expiry.number > now.number;
}

static inline ZxValue zx_mesh_empty_session(ZxRuntime *r) {
  ZxValue empty = zx_utf8(r, ""), zero = zx_number(0), no = zx_boolean(0);
  const char *keys[] = {"token",      "alias",        "aliasKnown",
                        "picture",    "pictureKnown", "expiresIn",
                        "serverTime", "loginTime",    "expiresAt"};
  ZxValue values[] = {empty, empty, no, zero, no, zero, zero, zero, zero};
  return zx_mesh_object(r, keys, values, 9);
}

ZxValue zx_mesh_encode_utf8(ZxRuntime *, ZxValue);
ZxValue zx_mesh_encode_hex(ZxRuntime *, ZxValue);
ZxValue zx_mesh_encode_base64url(ZxRuntime *, ZxValue);
ZxValue zx_mesh_decode_base64url(ZxRuntime *, ZxValue, double maximum);
ZxValue zx_mesh_node_origin(ZxRuntime *, ZxValue);
int zx_mesh_usable_document(ZxRuntime *, ZxValue);
ZxValue zx_mesh_read_recovery(ZxRuntime *, ZxValue, ZxValue);
ZxValue zx_mesh_write_recovery(ZxRuntime *, ZxValue);
ZxValue zx_mesh_read_keys(ZxRuntime *, ZxValue text, ZxValue provider);
ZxValue zx_mesh_write_keys(ZxRuntime *, ZxValue keys);
void zx_mesh_register_keys(ZxRuntime *);
void zx_mesh_register_backup(ZxRuntime *);
void zx_mesh_register_backup_operation(ZxRuntime *);
void zx_mesh_register_backup_wire(ZxRuntime *);
ZxValue zx_mesh_derive_backup(ZxRuntime *, ZxValue, ZxValue, ZxValue, ZxValue);
ZxValue zx_mesh_parse_backup(ZxRuntime *, ZxValue);
ZxValue zx_mesh_recovery_keys(ZxRuntime *, ZxValue);
ZxValue zx_mesh_seal_backup(ZxRuntime *, ZxValue, ZxValue, ZxValue, ZxValue);
ZxValue zx_mesh_open_backup(ZxRuntime *, ZxValue, ZxValue, ZxValue);
int zx_mesh_password(ZxValue, int);
int zx_mesh_lower_hex(ZxValue, size_t);
int zx_mesh_identifier(ZxValue, double minimum, double maximum);
int zx_mesh_collection(ZxValue);
void zx_mesh_register_envelope(ZxRuntime *);
void zx_mesh_register_policy(ZxRuntime *);
int zx_mesh_utf8_under(ZxRuntime *, ZxValue, size_t);
ZxValue zx_mesh_decode_object(ZxRuntime *, ZxValue);
ZxValue zx_mesh_header(ZxRuntime *, const char *, ZxValue);
ZxValue zx_mesh_transport_call(ZxRuntime *, ZxValue, const char *, ZxValue);
ZxValue zx_mesh_challenge_path(ZxRuntime *, ZxValue);
int zx_mesh_two_factor_code(ZxValue);
ZxValue zx_mesh_signed_post(ZxRuntime *, const char *, ZxValue, ZxValue);
void zx_mesh_register_account(ZxRuntime *);
void zx_mesh_register_login(ZxRuntime *);
void zx_mesh_register_social(ZxRuntime *);
void zx_mesh_register_sync(ZxRuntime *);
int zx_mesh_record_label(ZxValue, size_t);
ZxValue zx_mesh_record_aad(ZxRuntime *, ZxValue);
ZxValue zx_mesh_seal_record_v1(ZxRuntime *, ZxValue, ZxValue, ZxValue, ZxValue);
void zx_mesh_register_entity(ZxRuntime *);
void zx_mesh_register_device(ZxRuntime *);
void zx_mesh_register_storage(ZxRuntime *);
void zx_mesh_register_inbe(ZxRuntime *);
ZxValue zx_mesh_inbe_record_key(ZxRuntime *, ZxValue, const ZxValue *, size_t);
ZxValue zx_mesh_inbe_seal_request(ZxRuntime *, const ZxValue *, ZxValue);
ZxValue zx_mesh_inbe_open_page(ZxRuntime *, ZxValue, ZxValue, ZxValue, ZxValue);
ZxValue zx_mesh_create_device(ZxRuntime *, ZxValue, const ZxValue *, size_t);
ZxValue zx_mesh_read_device_key(ZxRuntime *, ZxValue, const ZxValue *, size_t);
void zx_mesh_register_inbe_sync(ZxRuntime *);
double zx_mesh_byte_length(ZxValue);
void zx_mesh_register_authorization(ZxRuntime *);
ZxValue zx_mesh_start_blob_authorization(ZxRuntime *, ZxValue, ZxValue);
void zx_mesh_register_client_id(ZxRuntime *);
void zx_mesh_register_account_request(ZxRuntime *);
ZxValue zx_mesh_parse_reward_claim(ZxRuntime *, ZxValue);
ZxValue zx_mesh_start_account_operation(ZxRuntime *, ZxValue options, ZxValue request,
                                        ZxValue host, int is_reward);
void zx_mesh_register_record(ZxRuntime *);
void zx_mesh_register_records(ZxRuntime *);
void zx_mesh_register_events(ZxRuntime *);
void zx_mesh_register_rewards(ZxRuntime *);
int zx_mesh_session_valid(ZxRuntime *, ZxValue, ZxValue);
ZxValue zx_mesh_start_login(ZxRuntime *, ZxValue, const ZxValue *, size_t);
ZxValue zx_mesh_prepare_login(ZxRuntime *, ZxValue, const ZxValue *, size_t);
ZxValue zx_mesh_accept_login(ZxRuntime *, ZxValue, const ZxValue *, size_t);
ZxValue zx_mesh_account_signer(ZxRuntime *, ZxValue, const ZxValue *, size_t);

void zx_mesh_register_release(ZxRuntime *);

#endif
