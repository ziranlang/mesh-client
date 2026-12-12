#include "wire.h"
#include "ziran_crypto.h"
#include "zx/json.h"
#include <stdlib.h>

static const double maximum_seconds = 9007199254740991.0;

enum {
  REGISTRATION_WINDOW = 3600,
  REGISTRATION_TEXT_LIMIT = 6 * (511 + 64 + 64 + 128 + 64 + MESH_MLDSA_PUBLIC_HEX) + 256
};

static ZxValue member(ZxRuntime *r, ZxValue object, const char *name) {
  return zx_get(r, object, zx_utf8(r, name));
}

static int same(ZxRuntime *r, ZxValue a, ZxValue b) {
  return zx_truth(zx_binary(r, 6, a, b));
}

static int hex(ZxValue text, size_t length) {
  if (text.type != ZX_STRING) {
    zx_error("bytes.isHex requires a string");
  }
  return text.heap->length == length && zx_hex_valid(text.heap->text, length);
}

static int positive_seconds(ZxValue value) {
  if (value.type != ZX_NUMBER) {
    zx_error("numeric operator requires numbers");
  }
  return value.number > 0 && value.number <= maximum_seconds &&
         floor(value.number) == value.number;
}

static double stored_seconds(ZxValue text) {
  if (text.type != ZX_STRING || !text.heap->length || text.heap->length > 18 ||
      text.heap->text[0] == '-') {
    return 0;
  }
  double value = 0;
  for (size_t i = 0; i < text.heap->length; i++) {
    unsigned digit = (unsigned)text.heap->text[i] - '0';
    if (digit > 9) {
      return 0;
    }
    value = value * 10 + digit;
  }
  return value > 0 && value <= maximum_seconds ? value : 0;
}

static int plain_field(ZxValue text, size_t limit) {
  if (text.type != ZX_STRING || !text.heap->length || text.heap->length > limit) {
    return 0;
  }
  for (size_t i = 0; i < text.heap->length; i++) {
    uint16_t c = text.heap->text[i];
    if (c < 33 || c > 126 || c == '"' || c == '\\') {
      return 0;
    }
  }
  return 1;
}

static ZxValue scope_origin(ZxRuntime *r, ZxValue scope) {
  ZxValue origin = member(r, scope, "origin");
  if (zx_truth(zx_binary(r, 10, member(r, origin, "length"), zx_number(512))) ||
      !hex(member(r, scope, "accountId"), 64) ||
      !plain_field(member(r, scope, "appId"), 64) ||
      !plain_field(member(r, scope, "clientId"), 128)) {
    return zx_utf8(r, "");
  }
  ZxValue node = zx_mesh_node_origin(r, origin);
  return node.heap->length <= 511 ? node : zx_utf8(r, "");
}

static int same_scope(ZxRuntime *r, ZxValue stored, ZxValue expected, ZxValue origin) {
  if (!origin.heap->length || stored.type != ZX_OBJECT) {
    return 0;
  }
  ZxValue text = member(r, stored, "origin");
  const char *names[] = {"accountId", "appId", "clientId"};
  if (text.type != ZX_STRING || text.heap->length > 512 ||
      !same(r, zx_mesh_node_origin(r, text), origin)) {
    return 0;
  }
  for (size_t i = 0; i < 3; i++) {
    if (!same(r, member(r, stored, names[i]), member(r, expected, names[i]))) {
      return 0;
    }
  }
  return 1;
}

static ZxValue read_session(ZxRuntime *r, ZxValue settings, ZxValue stored,
                            ZxValue expected, ZxValue now) {
  ZxValue origin = scope_origin(r, expected);
  if (!same_scope(r, stored, expected, origin) || settings.type != ZX_OBJECT) {
    return zx_void();
  }
  ZxValue token = member(r, settings, "sync_auth_token");
  if (token.type != ZX_STRING) {
    return zx_void();
  }
  double expires = stored_seconds(member(r, settings, "sync_auth_token_expires_at"));
  double server = stored_seconds(member(r, settings, "sync_auth_server_time"));
  double login = stored_seconds(member(r, settings, "sync_auth_login_local_time"));
  if (!server || !login || expires <= login || expires > maximum_seconds - 30) {
    return zx_void();
  }
  const char *keys[] = {"token",      "alias",        "aliasKnown",
                        "picture",    "pictureKnown", "expiresIn",
                        "serverTime", "loginTime",    "expiresAt"};
  ZxValue values[] = {token,
                      zx_utf8(r, ""),
                      zx_boolean(0),
                      zx_number(0),
                      zx_boolean(0),
                      zx_number(expires - login + 30),
                      zx_number(server),
                      zx_number(login),
                      zx_number(expires)};
  ZxValue value = zx_mesh_object(r, keys, values, 9);
  if (!zx_mesh_session_valid(r, value, now)) {
    return zx_void();
  }
  const char *bound_keys[] = {"origin", "accountId", "clientId", "value"};
  ZxValue bound[] = {origin, member(r, expected, "accountId"),
                     member(r, expected, "clientId"), value};
  return zx_mesh_object(r, bound_keys, bound, 4);
}

static int registration_current(ZxRuntime *r, ZxValue hint, ZxValue scope,
                                ZxValue device, ZxValue now) {
  ZxValue origin = scope_origin(r, scope);
  if (!origin.heap->length || !same(r, member(r, hint, "server"), origin) ||
      !same(r, member(r, hint, "account"), member(r, scope, "accountId")) ||
      !same(r, member(r, hint, "app"), member(r, scope, "appId")) ||
      !same(r, member(r, hint, "client"), member(r, scope, "clientId"))) {
    return 0;
  }
  ZxValue key = member(r, device, "keyId");
  if (!hex(key, 64) || !same(r, member(r, hint, "device"), key)) {
    return 0;
  }
  ZxValue public_key = member(r, device, "publicKey");
  if (!hex(public_key, MESH_MLDSA_PUBLIC_HEX) ||
      !same(r, member(r, hint, "publicKey"), public_key)) {
    return 0;
  }
  if (now.type != ZX_NUMBER) {
    zx_error("numeric operator requires numbers");
  }
  if (!(now.number >= 0) || floor(now.number) != now.number) {
    return 0;
  }
  ZxValue expires = member(r, hint, "expiresAt");
  return positive_seconds(expires) && expires.number > now.number &&
         expires.number - now.number <= REGISTRATION_WINDOW;
}

static ZxValue read_registration(ZxRuntime *r, ZxValue text, ZxValue scope,
                                 ZxValue device, ZxValue now) {
  if (zx_truth(zx_binary(r, 10, member(r, text, "length"),
                         zx_number(REGISTRATION_TEXT_LIMIT)))) {
    return zx_void();
  }
  ZxValue decoded = zx_json_parse(r, text, 1);
  ZxValue fields = member(r, decoded, "value");
  if (!zx_truth(member(r, decoded, "ok")) || fields.type != ZX_OBJECT) {
    return zx_void();
  }
  const char *names[] = {"server", "account",    "app",       "client",
                         "device", "public_key", "expires_at"};
  ZxValue values[7];
  for (size_t i = 0; i < 7; i++) {
    values[i] = member(r, fields, names[i]);
    if (values[i].type != (i < 6 ? ZX_STRING : ZX_NUMBER)) {
      return zx_void();
    }
  }
  const char *keys[] = {"server", "account",   "app",      "client",
                        "device", "publicKey", "expiresAt"};
  ZxValue hint = zx_mesh_object(r, keys, values, 7);
  return registration_current(r, hint, scope, device, now) ? hint : zx_void();
}

static ZxValue arg(const ZxValue *args, size_t n, size_t index) {
  return index < n ? args[index] : zx_void();
}

static ZxValue native_read_session(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                   size_t n) {
  (void)self;
  return read_session(r, arg(a, n, 0), arg(a, n, 1), arg(a, n, 2), arg(a, n, 3));
}

static ZxValue native_write_session(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                    size_t n) {
  (void)self;
  ZxValue session = arg(a, n, 0), scope = arg(a, n, 1), now = arg(a, n, 2);
  ZxValue origin = scope_origin(r, scope), value = member(r, session, "value");
  if (!origin.heap->length ||
      !same(r, zx_mesh_node_origin(r, member(r, session, "origin")), origin) ||
      !same(r, member(r, session, "accountId"), member(r, scope, "accountId")) ||
      !same(r, member(r, session, "clientId"), member(r, scope, "clientId")) ||
      !zx_mesh_session_valid(r, value, now)) {
    return zx_void();
  }
  ZxValue expires = member(r, value, "expiresAt"),
          server = member(r, value, "serverTime"),
          login = member(r, value, "loginTime");
  if (!positive_seconds(expires) || !positive_seconds(server) ||
      !positive_seconds(login) || expires.number > maximum_seconds - 30) {
    return zx_void();
  }
  const char *keys[] = {"sync_auth_token", "sync_auth_token_expires_at",
                        "sync_auth_server_time", "sync_auth_login_local_time"};
  ZxValue values[] = {member(r, value, "token"), zx_text(r, expires),
                      zx_text(r, server), zx_text(r, login)};
  return zx_mesh_object(r, keys, values, 4);
}

static ZxValue clear_settings(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  (void)a;
  (void)n;
  const char *keys[] = {"sync_auth_token", "sync_auth_token_expires_at",
                        "sync_auth_server_time", "sync_auth_login_local_time"};
  ZxValue empty = zx_utf8(r, "");
  ZxValue values[] = {empty, empty, empty, empty};
  return zx_mesh_object(r, keys, values, 4);
}

static ZxValue media_keys(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  ZxValue scope = arg(a, n, 0), origin = scope_origin(r, scope);
  if (!origin.heap->length) {
    return zx_void();
  }
  ZxValue input = zx_binary(
      r, 0, zx_binary(r, 0, member(r, scope, "accountId"), zx_utf8(r, "\n")), origin);
  size_t size;
  char *text = zx_to_utf8_bytes(r, input, &size);
  uint8_t digest[32];
  ZxCryptoBytes span = {(const uint8_t *)text, size};
  zx_crypto_digest(ZX_CRYPTO_SHA256, &span, 1, digest);
  free(text);
  char prefix[sizeof "sync_node_" - 1 + 64 + sizeof ".media_auth_server_time"];
  memcpy(prefix, "sync_node_", 10);
  zx_hex_encode(digest, prefix + 10, sizeof digest);
  memcpy(prefix + 74, ".media_auth_", 12);
  const char *suffixes[] = {"token", "expires", "server_time", "login_time"};
  const char *keys[] = {"token", "expires", "serverTime", "loginTime"};
  ZxValue values[4];
  for (size_t i = 0; i < 4; i++) {
    strcpy(prefix + 86, suffixes[i]);
    values[i] = zx_utf8(r, prefix);
  }
  return zx_mesh_object(r, keys, values, 4);
}

static ZxValue native_read_registration(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                        size_t n) {
  (void)self;
  return read_registration(r, arg(a, n, 0), arg(a, n, 1), arg(a, n, 2), arg(a, n, 3));
}

static ZxValue write_registration(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                  size_t n) {
  (void)self;
  ZxValue hint = arg(a, n, 0);
  if (!registration_current(r, hint, arg(a, n, 1), arg(a, n, 2), arg(a, n, 3))) {
    return zx_void();
  }
  const char *from[] = {"server", "account",   "app",      "client",
                        "device", "publicKey", "expiresAt"};
  const char *keys[] = {"server", "account",    "app",       "client",
                        "device", "public_key", "expires_at"};
  ZxValue values[7];
  for (size_t i = 0; i < 7; i++) {
    values[i] = member(r, hint, from[i]);
  }
  return zx_json_stringify(r, zx_mesh_object(r, keys, values, 7));
}

static ZxValue restore_session(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  ZxValue saved = arg(a, n, 0), expected = arg(a, n, 1), device = arg(a, n, 2),
          now = arg(a, n, 3);
  ZxValue session = read_session(r, member(r, saved, "settings"),
                                 member(r, saved, "scope"), expected, now);
  if (session.type == ZX_VOID) {
    return session;
  }
  ZxValue registration = member(r, saved, "registration");
  const char *keys[] = {"session", "registered"};
  ZxValue values[] = {session,
                      registration.type == ZX_STRING
                          ? read_registration(r, registration, expected, device, now)
                          : zx_void()};
  return zx_mesh_object(r, keys, values, 2);
}

void zx_mesh_register_storage(ZxRuntime *r) {
  zx_register_native(r, "mesh.readSession", native_read_session);
  zx_register_native(r, "mesh.writeSession", native_write_session);
  zx_register_native(r, "mesh.clearSessionSettings", clear_settings);
  zx_register_native(r, "mesh.mediaSessionKeys", media_keys);
  zx_register_native(r, "mesh.readRegistration", native_read_registration);
  zx_register_native(r, "mesh.writeRegistration", write_registration);
  zx_register_native(r, "mesh.restoreSession", restore_session);
}
