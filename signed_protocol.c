#include "signed_protocol.h"
#include <stdio.h>
#include <string.h>

static const int64_t safe_max = INT64_C(9007199254740991);

static int hex_case(const char *s, size_t n, int uppercase) {
  if (!s) {
    return 0;
  }
  for (size_t i = 0; i < n; i++) {
    if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f') ||
          (uppercase && s[i] >= 'A' && s[i] <= 'F'))) {
      return 0;
    }
  }
  return s[n] == 0;
}

static int hex(const char *s, size_t n) {
  return hex_case(s, n, 0);
}

static int text(const char *s, size_t max) {
  if (!s || !s[0]) {
    return 0;
  }
  for (size_t i = 0; i <= max; i++) {
    unsigned char c = (unsigned char)s[i];
    if (!c) {
      return 1;
    }
    if (i == max || c < 33 || c > 126 || c == '"' || c == '\\') {
      return 0;
    }
  }
  return 0;
}

static void digest_hex(const unsigned char *digest, char out[65]) {
  static const char digits[] = "0123456789abcdef";
  for (size_t i = 0; i < 32; i++) {
    out[2 * i] = digits[digest[i] >> 4];
    out[2 * i + 1] = digits[digest[i] & 15];
  }
  out[64] = 0;
}

static int empty(char *out, size_t capacity) {
  if (!out || !capacity) {
    return 0;
  }
  out[0] = 0;
  return 1;
}

static int copy(char *out, size_t capacity, const char *value, int n, size_t limit) {
  if (n < 0 || (size_t)n >= limit || (size_t)n >= capacity) {
    return 0;
  }
  memcpy(out, value, (size_t)n + 1);
  return 1;
}

static int sign_message(ZxMeshWireSigner sign, void *context, const char *message,
                        int n, size_t limit, char *signature, size_t digits) {
  memset(signature, 0, digits + 1);
  return n > 0 && (size_t)n < limit && sign &&
         sign(context, (const unsigned char *)message, (size_t)n, signature,
              digits + 1) == 1 &&
         hex(signature, digits);
}

int zx_mesh_wire_login_body(ZxMeshSignedProtocol p, const ZxMeshWireIdentity *id,
                            char *body, size_t capacity) {
  char value[ZX_MESH_WIRE_LOGIN_BODY_CAPACITY];
  if (!empty(body, capacity) || p != ZX_MESH_SIGNED_PROTOCOL_DAOCHI || !id ||
      !hex(id->account_id, 64) || !hex(id->public_key_hex, 2624) ||
      !text(id->client_id, 128)) {
    return 0;
  }
  int n =
      snprintf(value, sizeof value,
               "{\"user_id_hash\":\"%s\",\"client_id\":\"%s\",\"public_key\":\"%s\"}",
               id->account_id, id->client_id, id->public_key_hex);
  return copy(body, capacity, value, n, sizeof value);
}

int zx_mesh_wire_login_signature(ZxMeshSignedProtocol p, const unsigned char digest[32],
                                 const char *nonce, ZxMeshWireSigner sign,
                                 void *context, char *signature, size_t capacity) {
  char message[256], hash[65], signed_hex[ZX_MESH_WIRE_SIGNATURE_CAPACITY];
  if (!empty(signature, capacity) || p != ZX_MESH_SIGNED_PROTOCOL_DAOCHI || !digest ||
      !hex_case(nonce, 64, 1) || capacity < sizeof signed_hex) {
    return 0;
  }
  digest_hex(digest, hash);
  int n = snprintf(message, sizeof message,
                   "daochi-sync-v1\nPOST\n/api/v1/sync/login\n%s\n%s\n", hash, nonce);
  return sign_message(sign, context, message, n, sizeof message, signed_hex, 4840) &&
         copy(signature, capacity, signed_hex, 4840, sizeof signed_hex);
}

int zx_mesh_wire_registration(ZxMeshSignedProtocol p, const ZxMeshWireRegistration *r,
                              ZxMeshWireSigner sign, void *context, char *body,
                              size_t capacity) {
  char message[768], signature[ZX_MESH_WIRE_SIGNATURE_CAPACITY];
  char value[ZX_MESH_WIRE_REGISTRATION_CAPACITY];
  if (!empty(body, capacity) || p != ZX_MESH_SIGNED_PROTOCOL_DAOCHI || !r ||
      !hex(r->account_id, 64) || !text(r->app_id, 128) || !hex(r->device_key_id, 64) ||
      !text(r->client_id, 128) || !hex(r->public_key_hex, 64) || !hex(r->nonce, 64) ||
      r->now < 1 || r->now > safe_max - 300) {
    return 0;
  }
  long long expires = (long long)(r->now + 300);
  int n = snprintf(message, sizeof message,
                   "daochi-device-registration-v1\n%s\n%s\n%s\n%s\n%s\n%s\n%lld\n",
                   r->account_id, r->app_id, r->device_key_id, r->client_id,
                   r->public_key_hex, r->nonce, expires);
  if (!sign_message(sign, context, message, n, sizeof message, signature, 4840)) {
    return 0;
  }
  n = snprintf(
      value, sizeof value,
      "{\"app_id\":\"%s\",\"device_key_id\":\"%s\",\"client_id\":\"%s\",\"public_key\":"
      "\"%s\",\"nonce\":\"%s\",\"expires_at\":%lld,\"signature\":\"%s\"}",
      r->app_id, r->device_key_id, r->client_id, r->public_key_hex, r->nonce, expires,
      signature);
  return copy(body, capacity, value, n, sizeof value);
}

int zx_mesh_wire_transaction(ZxMeshSignedProtocol p, const ZxMeshWireTransaction *t,
                             ZxMeshWireSigner account_sign, void *account_context,
                             ZxMeshWireSigner device_sign, void *device_context,
                             char *header, size_t capacity) {
  char message[2048], hash[65], account[ZX_MESH_WIRE_SIGNATURE_CAPACITY], device[129];
  char value[ZX_MESH_WIRE_HEADER_CAPACITY];
  if (!empty(header, capacity) || p != ZX_MESH_SIGNED_PROTOCOL_DAOCHI || !t ||
      !hex(t->account_id, 64) || !text(t->app_id, 128) || !hex(t->device_key_id, 64) ||
      !hex(t->tx_id, 64) || !hex(t->nonce, 64) || !text(t->method, 6) ||
      (strcmp(t->method, "GET") && strcmp(t->method, "POST") &&
       strcmp(t->method, "PUT") && strcmp(t->method, "HEAD") &&
       strcmp(t->method, "DELETE")) ||
      !text(t->path, 1024) || t->path[0] != '/' || !t->body_sha256 ||
      t->expires_at < 1) {
    return 0;
  }
  digest_hex(t->body_sha256, hash);
  long long expires = (long long)t->expires_at;
  int n = snprintf(message, sizeof message,
                   "daochi-tx-v1\n6\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%lld\n", t->tx_id,
                   t->account_id, t->app_id, t->device_key_id, t->method, t->path, hash,
                   t->nonce, expires);
  if (!sign_message(account_sign, account_context, message, n, sizeof message, account,
                    4840) ||
      !sign_message(device_sign, device_context, message, n, sizeof message, device,
                    128)) {
    return 0;
  }
  n = snprintf(
      value, sizeof value,
      "{\"protocol_version\":6,\"tx_id\":\"%s\",\"account_id\":\"%s\",\"app_id\":\"%"
      "s\",\"device_key_id\":\"%s\",\"method\":\"%s\",\"path\":\"%s\",\"body_sha256\":"
      "\"%s\",\"nonce\":\"%s\",\"expires_at\":%lld,\"signature_context\":\"daochi-tx-"
      "v1\",\"signature\":\"%s\",\"device_signature\":\"%s\"}",
      t->tx_id, t->account_id, t->app_id, t->device_key_id, t->method, t->path, hash,
      t->nonce, expires, account, device);
  return copy(header, capacity, value, n, sizeof value);
}
