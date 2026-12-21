#include "wire.h"
#include "ziran_crypto.h"
#include "json-wire.h"
#include "zx/sha256.h"
#include <math.h>
#include <stdlib.h>
#include <string.h>

static const double SAFE_INTEGER_MAX = 9007199254740991.0;

int zx_mesh_utf8_under(ZxRuntime *r, ZxValue text, size_t limit) {
  if (text.type != ZX_STRING || text.heap->length >= limit) {
    return 0;
  }
  size_t length;
  free(zx_to_utf8_bytes(r, text, &length));
  return length < limit;
}

static int ascii_range(ZxValue value, size_t maximum, int allow_backslash) {
  if (value.type != ZX_STRING || value.heap->length > maximum) {
    return 0;
  }
  for (size_t i = 0; i < value.heap->length; i++) {
    unsigned c = value.heap->text[i];
    if (c < 33 || c > 126 || (!allow_backslash && c == '\\')) {
      return 0;
    }
  }
  return 1;
}

static int contains_nul(ZxValue text) {
  for (size_t i = 0; i < text.heap->length; i++) {
    if (!text.heap->text[i]) {
      return 1;
    }
  }
  return 0;
}

static int account_valid(ZxRuntime *r, ZxValue identity) {
  return zx_mesh_hex(zx_mesh_field(r, identity, "accountId"), 64) &&
         zx_mesh_hex(zx_mesh_field(r, identity, "publicKey"), 2624);
}

static ZxValue optional_code(ZxRuntime *r, const ZxValue *args, size_t n, size_t at) {
  return n > at && args[at].type != ZX_VOID ? args[at] : zx_utf8(r, "");
}

// A password grant from /api/v1/account/password/verify: base64url text.
static int grant_valid(ZxValue grant) {
  if (grant.type == ZX_VOID) {
    return 1;
  }
  if (grant.type != ZX_STRING || grant.heap->length < 16 || grant.heap->length > 512) {
    return 0;
  }
  for (size_t i = 0; i < grant.heap->length; i++) {
    unsigned c = grant.heap->text[i];
    if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
        c != '-' && c != '_') {
      return 0;
    }
  }
  return 1;
}

static ZxValue optional_grant(ZxRuntime *r, ZxValue value) {
  (void)r;
  return value.type == ZX_STRING && value.heap->length ? value : zx_void();
}

static ZxValue encode_login(ZxRuntime *r, ZxValue identity, ZxValue code,
                            ZxValue grant) {
  ZxValue client = zx_mesh_field(r, identity, "clientId");
  if (client.type != ZX_STRING || !client.heap->length || contains_nul(client) ||
      !zx_mesh_two_factor_code(code) || !grant_valid(grant)) {
    return zx_void();
  }
  const char *keys[] = {"user_id_hash", "client_id", "public_key", NULL, NULL, NULL};
  ZxValue values[] = {zx_mesh_field(r, identity, "accountId"),
                      client,
                      zx_mesh_field(r, identity, "publicKey"),
                      zx_void(),
                      zx_void(),
                      zx_void()};
  size_t count = 3;
  if (zx_truth(zx_mesh_field(r, identity, "restore"))) {
    keys[count] = "restore";
    values[count++] = zx_boolean(1);
  }
  if (grant.type == ZX_STRING) {
    keys[count] = "password_grant";
    values[count++] = grant;
  }
  if (code.heap->length) {
    keys[count] = "two_factor_code";
    values[count++] = code;
  }
  ZxValue body = zx_mesh_json_write(r, zx_mesh_object(r, keys, values, count));
  return zx_mesh_utf8_under(r, body, 4096) ? body : zx_void();
}

ZxValue zx_mesh_decode_object(ZxRuntime *r, ZxValue text) {
  ZiranJsonHostResult decoded = ziran_json_host_read(r, text);
  return !decoded.error && decoded.value.type == ZX_OBJECT ? decoded.value : zx_void();
}

static ZxValue account_identity(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                size_t n) {
  (void)self;
  return zx_boolean(n && account_valid(r, a[0]));
}

static ZxValue login_body(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return n && account_valid(r, a[0])
             ? encode_login(r, a[0], optional_code(r, a, n, 1), zx_void())
             : zx_void();
}

ZxValue zx_mesh_challenge_path(ZxRuntime *r, ZxValue account) {
  if (!zx_mesh_hex(account, 64)) {
    return zx_void();
  }
  static const char prefix[] = "/api/v1/sync/challenge?user_id=";
  char path[sizeof prefix - 1 + 64];
  memcpy(path, prefix, sizeof prefix - 1);
  for (size_t i = 0; i < 64; i++) {
    path[sizeof prefix - 1 + i] = (char)account.heap->text[i];
  }
  return zx_utf8_bytes(r, path, sizeof path);
}

static ZxValue challenge_path(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return n ? zx_mesh_challenge_path(r, a[0]) : zx_void();
}

int zx_mesh_two_factor_code(ZxValue value) {
  return ascii_range(value, 8192, 1);
}

static ZxValue two_factor_code(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)r;
  (void)self;
  return zx_boolean(n && zx_mesh_two_factor_code(a[0]));
}

static ZxValue normalize_code(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  if (!n || a[0].type != ZX_STRING) {
    return zx_utf8(r, "");
  }
  uint16_t units[16];
  size_t length = 0;
  for (size_t i = 0; i < a[0].heap->length; i++) {
    uint16_t c = a[0].heap->text[i];
    if (c == '\t' || c == ' ' || c == '-') {
      continue;
    }
    if (length == sizeof units / sizeof *units) {
      return zx_utf8(r, "");
    }
    units[length++] = c;
  }
  if (length == 6) {
    for (size_t i = 0; i < length; i++) {
      if (units[i] < '0' || units[i] > '9') {
        return zx_utf8(r, "");
      }
    }
    return zx_string(r, units, length);
  }
  ZxValue code = zx_string(r, units, length);
  return zx_mesh_hex(code, 16) ? code : zx_utf8(r, "");
}

static ZxValue prepare_error(ZxRuntime *r, int code) {
  const char *keys[] = {"ok", "code"};
  ZxValue values[] = {zx_boolean(0), zx_number(code)};
  return zx_mesh_object(r, keys, values, 2);
}

ZxValue zx_mesh_header(ZxRuntime *r, const char *name, ZxValue value) {
  const char *keys[] = {"name", "value"};
  ZxValue values[] = {zx_utf8(r, name), value};
  return zx_mesh_object(r, keys, values, 2);
}

ZxValue zx_mesh_signed_post(ZxRuntime *r, const char *path, ZxValue body,
                            ZxValue nonce) {
  static const char prefix[] = "mesh-sync-v1\nPOST\n";
  size_t path_length = strlen(path);
  char message[sizeof prefix - 1 + path_length + 1 + 64 + 1 + 64 + 1];
  memcpy(message, prefix, sizeof prefix - 1);
  size_t at = sizeof prefix - 1;
  memcpy(message + at, path, path_length);
  at += path_length;
  message[at++] = '\n';
  size_t length;
  char *bytes = zx_to_utf8_bytes(r, body, &length);
  zx_sha256_hex(bytes, length, message + at);
  zx_crypto_clear(bytes, length);
  free(bytes);
  at += 64;
  message[at++] = '\n';
  for (size_t i = 0; i < 64; i++) {
    message[at++] = (char)nonce.heap->text[i];
  }
  message[at++] = '\n';
  return zx_utf8_bytes(r, message, at);
}

ZxValue zx_mesh_prepare_login(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  if (!n || !account_valid(r, a[0])) {
    return prepare_error(r, 2);
  }
  ZxValue code = optional_code(r, a, n, 3);
  int code_in_body = n > 4 && zx_truth(a[4]);
  ZxValue grant = n > 5 ? optional_grant(r, a[5]) : zx_void();
  ZxValue body = encode_login(r, a[0], code_in_body ? code : zx_utf8(r, ""), grant);
  if (body.type == ZX_VOID || !zx_mesh_two_factor_code(code)) {
    return prepare_error(r, 3);
  }
  if (n < 2 || !zx_mesh_utf8_under(r, a[1], 4096)) {
    return prepare_error(r, 4);
  }
  ZxValue challenge = zx_mesh_decode_object(r, a[1]);
  ZxValue nonce =
      challenge.type == ZX_OBJECT ? zx_mesh_field(r, challenge, "nonce") : zx_void();
  if (!zx_mesh_hex(nonce, 64)) {
    return prepare_error(r, 4);
  }
  ZxValue input = zx_mesh_signed_post(r, "/api/v1/sync/login", body, nonce);
  ZxValue keep[] = {body, code};
  ZxRoots roots = {r->roots, keep, sizeof keep / sizeof *keep};
  r->roots = &roots;
  ZxValue signature = zx_call(r, n > 2 ? a[2] : zx_void(), &input, 1);
  r->roots = roots.parent;
  if (!zx_mesh_hex(signature, 4840)) {
    return prepare_error(r, 5);
  }
  ZxValue headers[5] = {
      zx_mesh_header(r, "Accept", zx_utf8(r, "application/json")),
      zx_mesh_header(r, "Content-Type", zx_utf8(r, "application/json")),
      zx_mesh_header(r, "X-Mesh-User", zx_mesh_field(r, a[0], "accountId")),
      zx_mesh_header(r, "X-Mesh-Signature", signature)};
  size_t count = 4;
  if (code.heap->length && !code_in_body) {
    headers[count++] = zx_mesh_header(r, "X-Mesh-2FA", code);
  }
  const char *keys[] = {"ok", "body", "headers"};
  ZxValue values[] = {zx_boolean(1), body, zx_array(r, headers, count)};
  return zx_mesh_object(r, keys, values, 3);
}

static const char *rejection(double status, ZxValue error, int *code) {
  if (status == 401.0 && zx_mesh_text_is(error, "2fa_required")) {
    *code = 8;
    return "two-factor";
  }
  if (status == 401.0 && zx_mesh_text_is(error, "invalid 2fa code")) {
    *code = 7;
    return "two-factor-invalid";
  }
  if (status == 429.0 && zx_mesh_text_is(error, "2fa rate limit exceeded")) {
    *code = 6;
    return "two-factor-rate-limit";
  }
  return NULL;
}

static ZxValue factor_rejection(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                size_t n) {
  (void)self;
  int code;
  const char *why =
      n > 1 && a[0].type == ZX_NUMBER ? rejection(a[0].number, a[1], &code) : NULL;
  return why ? zx_utf8(r, why) : zx_void();
}

static int safe_integer(ZxValue value) {
  return value.type == ZX_NUMBER && value.number >= 0 &&
         value.number <= SAFE_INTEGER_MAX && floor(value.number) == value.number;
}

static int token_valid(ZxValue token) {
  return ascii_range(token, 4095, 0) && token.heap->length;
}

static ZxValue accept_error(ZxRuntime *r, int code, const char *reason) {
  const char *keys[] = {"state", "code", "twoFactor"};
  ZxValue values[] = {zx_utf8(r, "error"), zx_number(code),
                      reason ? zx_utf8(r, reason) : zx_void()};
  return zx_mesh_object(r, keys, values, reason ? 3 : 2);
}

ZxValue zx_mesh_accept_login(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  if (n < 2 || !safe_integer(a[0]) || !zx_mesh_utf8_under(r, a[1], 8192)) {
    return accept_error(r, 3, NULL);
  }
  ZxValue response = zx_mesh_decode_object(r, a[1]);
  ZxValue error =
      response.type == ZX_OBJECT ? zx_mesh_field(r, response, "error") : zx_void();
  double status = a[0].number;
  int code;
  const char *reason = rejection(status, error, &code);
  if (reason) {
    return accept_error(r, code, reason);
  }
  if (status == 401.0) {
    return accept_error(r, 7, NULL);
  }
  if (status < 200.0 || status >= 300.0) {
    return accept_error(r, 6, NULL);
  }
  ZxValue token =
      response.type == ZX_OBJECT ? zx_mesh_field(r, response, "auth_token") : zx_void();
  if (!token_valid(token) || n < 3 || !safe_integer(a[2])) {
    return accept_error(r, 3, NULL);
  }
  ZxValue lifetime = zx_mesh_field(r, response, "expires_in_seconds");
  ZxValue server = zx_mesh_field(r, response, "server_time");
  ZxValue alias = zx_mesh_field(r, response, "account_alias");
  ZxValue picture = zx_mesh_field(r, response, "profile_icon");
  int alias_known = zx_mesh_utf8_under(r, alias, 40) && !contains_nul(alias);
  int picture_known = safe_integer(picture) && picture.number <= 2147483647.0;
  double expires_in = safe_integer(lifetime) ? lifetime.number : 3600.0;
  double now = a[2].number;
  double expires_at = expires_in > 30 && expires_in <= SAFE_INTEGER_MAX - now
                          ? now + expires_in - 30
                          : now;
  const char *session_keys[] = {"token",      "alias",        "aliasKnown",
                                "picture",    "pictureKnown", "expiresIn",
                                "serverTime", "loginTime",    "expiresAt"};
  ZxValue session_values[] = {token,
                              alias_known ? alias : zx_utf8(r, ""),
                              zx_boolean(alias_known),
                              picture_known ? picture : zx_number(0),
                              zx_boolean(picture_known),
                              zx_number(expires_in),
                              safe_integer(server) ? server : zx_number(0),
                              a[2],
                              zx_number(expires_at)};
  const char *keys[] = {"state", "session"};
  ZxValue values[] = {zx_utf8(r, "ready"),
                      zx_mesh_object(r, session_keys, session_values, 9)};
  return zx_mesh_object(r, keys, values, 2);
}

int zx_mesh_session_valid(ZxRuntime *r, ZxValue session, ZxValue time) {
  if (!safe_integer(time)) {
    return 0;
  }
  ZxValue login = zx_mesh_field(r, session, "loginTime");
  ZxValue expires = zx_mesh_field(r, session, "expiresAt");
  return login.type == ZX_NUMBER && time.number >= login.number &&
         token_valid(zx_mesh_field(r, session, "token")) && expires.type == ZX_NUMBER &&
         expires.number > time.number;
}

static ZxValue session_valid(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return zx_boolean(n >= 2 && zx_mesh_session_valid(r, a[0], a[1]));
}

static ZxValue login_state(ZxRuntime *r, const char *state) {
  const char *fields[] = {"state"};
  ZxValue values[] = {zx_utf8(r, state)};
  return zx_mesh_object(r, fields, values, 1);
}

static void login_set(ZxRuntime *r, ZxValue state, const char *key, ZxValue value) {
  zx_set(r, state, zx_utf8(r, key), value);
}

static void erase_login_secret(ZxRuntime *r, ZxValue state) {
  login_set(r, state, "sign", zx_void());
  login_set(r, state, "twoFactor", zx_utf8(r, ""));
  login_set(r, state, "passwordGrant", zx_void());
}

static ZxValue finish_login(ZxRuntime *r, ZxValue state, ZxValue result) {
  login_set(r, state, "final", result);
  return result;
}

static ZxValue fail_login(ZxRuntime *r, ZxValue state, ZxValue code, ZxValue reason,
                          ZxValue two_factor) {
  erase_login_secret(r, state);
  const char *fields[] = {"state", "code", "transport", "twoFactor"};
  ZxValue values[] = {zx_utf8(r, "error"), code, reason, two_factor};
  return finish_login(
      r, state, zx_mesh_object(r, fields, values, two_factor.type == ZX_VOID ? 3 : 4));
}

static ZxValue fail_code(ZxRuntime *r, ZxValue state, int code) {
  return fail_login(r, state, zx_number(code), zx_utf8(r, ""), zx_void());
}

static int challenging(ZxRuntime *r, ZxValue state) {
  return zx_mesh_text_is(zx_mesh_field(r, state, "stage"), "challenge");
}

ZxValue zx_mesh_transport_call(ZxRuntime *r, ZxValue state, const char *method,
                               ZxValue arg) {
  ZxValue transport = zx_mesh_field(r, state, "transport");
  ZxRoots roots = {r->roots, &arg, 1};
  r->roots = &roots;
  ZxValue result = zx_call(r, zx_mesh_field(r, transport, method), &arg, 1);
  r->roots = roots.parent;
  return result;
}

static ZxValue transport_failure(ZxRuntime *r, ZxValue state, ZxValue reply) {
  int code = challenging(r, state) ? 4 : 6;
  ZxValue reason = zx_mesh_text_is(zx_mesh_field(r, reply, "state"), "error")
                       ? zx_mesh_field(r, reply, "error")
                       : zx_utf8(r, "protocol");
  return fail_login(r, state, zx_number(code), reason, zx_void());
}

static void send_login_request(ZxRuntime *r, ZxValue state, ZxValue path,
                               const char *method, ZxValue headers, ZxValue body,
                               int max_bytes) {
  ZxValue url = zx_binary(r, 0, zx_mesh_field(r, state, "origin"), path);
  const char *fields[] = {"url", "method", "headers", "body", "timeout", "maxBytes"};
  ZxValue values[] = {url,  zx_utf8(r, method), headers,
                      body, zx_number(10000),   zx_number(max_bytes)};
  ZxValue reply =
      zx_mesh_transport_call(r, state, "start", zx_mesh_object(r, fields, values, 6));
  ZxValue id = zx_mesh_field(r, reply, "id");
  if (zx_mesh_text_is(zx_mesh_field(r, reply, "state"), "started") &&
      safe_integer(id) && id.number >= 1 && id.number <= 2147483647.0) {
    login_set(r, state, "id", id);
  } else {
    transport_failure(r, state, reply);
  }
}

static ZxValue pending_login(ZxRuntime *r, ZxValue state) {
  const char *fields[] = {"state", "stage"};
  ZxValue values[] = {zx_utf8(r, "pending"), zx_mesh_field(r, state, "stage")};
  return zx_mesh_object(r, fields, values, 2);
}

static ZxValue continue_login(ZxRuntime *r, ZxValue state, ZxValue status,
                              ZxValue body) {
  if (status.type != ZX_NUMBER || status.number != 200.0) {
    return fail_code(r, state,
                     status.type == ZX_NUMBER && status.number == 401.0 ? 7 : 4);
  }
  ZxValue args[] = {zx_mesh_field(r, state, "identity"),
                    body,
                    zx_mesh_field(r, state, "sign"),
                    zx_mesh_field(r, state, "twoFactor"),
                    zx_mesh_field(r, state, "twoFactorInBody"),
                    zx_mesh_field(r, state, "passwordGrant")};
  if (args[2].type == ZX_VOID) {
    return fail_code(r, state, 5);
  }
  ZxValue prepared = zx_mesh_prepare_login(r, zx_void(), args, 6);
  erase_login_secret(r, state);
  if (!zx_truth(zx_mesh_field(r, prepared, "ok"))) {
    return fail_login(r, state, zx_mesh_field(r, prepared, "code"), zx_utf8(r, ""),
                      zx_void());
  }
  login_set(r, state, "stage", zx_utf8(r, "login"));
  send_login_request(r, state, zx_utf8(r, "/api/v1/sync/login"), "POST",
                     zx_mesh_field(r, prepared, "headers"),
                     zx_mesh_field(r, prepared, "body"), 8191);
  ZxValue final = zx_mesh_field(r, state, "final");
  return final.type == ZX_VOID ? pending_login(r, state) : final;
}

static ZxValue accept_bound_session(ZxRuntime *r, ZxValue state, ZxValue status,
                                    ZxValue body) {
  ZxValue args[] = {status, body, zx_void()};
  ZxRoots roots = {r->roots, args, 3};
  r->roots = &roots;
  args[2] = zx_call(r, zx_mesh_field(r, state, "clock"), NULL, 0);
  ZxValue accepted = zx_mesh_accept_login(r, zx_void(), args, 3);
  r->roots = roots.parent;
  if (zx_mesh_text_is(zx_mesh_field(r, accepted, "state"), "error")) {
    return fail_login(r, state, zx_mesh_field(r, accepted, "code"), zx_utf8(r, ""),
                      zx_mesh_field(r, accepted, "twoFactor"));
  }
  ZxValue identity = zx_mesh_field(r, state, "identity");
  const char *session_fields[] = {"origin", "accountId", "clientId", "value"};
  ZxValue session[] = {
      zx_mesh_field(r, state, "origin"), zx_mesh_field(r, identity, "accountId"),
      zx_mesh_field(r, identity, "clientId"), zx_mesh_field(r, accepted, "session")};
  const char *fields[] = {"state", "session"};
  ZxValue values[] = {zx_utf8(r, "ready"),
                      zx_mesh_object(r, session_fields, session, 4)};
  return finish_login(r, state, zx_mesh_object(r, fields, values, 2));
}

static ZxValue poll_login(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)args;
  (void)n;
  ZxValue state = self.heap->items[0];
  ZxValue final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue reply =
      zx_mesh_transport_call(r, state, "poll", zx_mesh_field(r, state, "id"));
  ZxValue phase = zx_mesh_field(r, reply, "state");
  if (zx_mesh_text_is(phase, "pending")) {
    return pending_login(r, state);
  }
  login_set(r, state, "id", zx_number(0));
  if (!zx_mesh_text_is(phase, "done")) {
    return transport_failure(r, state, reply);
  }
  ZxValue status = zx_mesh_field(r, reply, "status");
  ZxValue body = zx_mesh_field(r, reply, "body");
  return challenging(r, state) ? continue_login(r, state, status, body)
                               : accept_bound_session(r, state, status, body);
}

static ZxValue cancel_login(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)args;
  (void)n;
  ZxValue state = self.heap->items[0];
  ZxValue final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue id = zx_mesh_field(r, state, "id");
  if (zx_truth(id)) {
    zx_mesh_transport_call(r, state, "cancel", id);
  }
  login_set(r, state, "id", zx_number(0));
  erase_login_secret(r, state);
  return finish_login(r, state, login_state(r, "cancelled"));
}

ZxValue zx_mesh_start_login(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)self;
  if (n < 2) {
    return zx_void();
  }
  ZxValue options = args[0], source_identity = zx_mesh_field(r, options, "identity");
  ZxValue origin = zx_mesh_node_origin(r, zx_mesh_field(r, options, "origin"));
  const char *identity_fields[] = {"accountId", "publicKey", "clientId", "restore"};
  ZxValue identity_values[4];
  for (size_t i = 0; i < 4; i++) {
    identity_values[i] = zx_mesh_field(r, source_identity, identity_fields[i]);
  }
  ZxValue identity = zx_mesh_object(r, identity_fields, identity_values, 4);
  ZxValue clock = zx_mesh_field(r, options, "now");
  ZxValue sign = zx_mesh_field(r, options, "sign");
  ZxValue two_factor = zx_mesh_field(r, options, "twoFactor");
  if (two_factor.type == ZX_VOID || two_factor.type == ZX_NULL) {
    two_factor = zx_utf8(r, "");
  }
  ZxValue in_body = zx_mesh_field(r, options, "twoFactorInBody");
  in_body = zx_boolean(in_body.type == ZX_BOOLEAN && zx_truth(in_body));
  ZxValue grant = optional_grant(r, zx_mesh_field(r, options, "passwordGrant"));
  const char *fields[] = {"origin",    "identity",        "clock",        "sign",
                          "twoFactor", "twoFactorInBody", "stage",        "id",
                          "transport", "final",           "passwordGrant"};
  ZxValue values[] = {origin,
                      identity,
                      clock,
                      sign,
                      two_factor,
                      in_body,
                      zx_utf8(r, "challenge"),
                      zx_number(0),
                      args[1],
                      zx_void(),
                      grant};
  ZxValue state = zx_mesh_object(r, fields, values, 11);
  ZxRoots roots = {r->roots, &state, 1};
  r->roots = &roots;
  if (!zx_truth(origin)) {
    fail_code(r, state, 1);
  } else if (!account_valid(r, identity)) {
    fail_code(r, state, 2);
  } else if (encode_login(r, identity, zx_truth(in_body) ? two_factor : zx_utf8(r, ""),
                          grant)
                     .type == ZX_VOID ||
             !zx_mesh_two_factor_code(two_factor)) {
    fail_code(r, state, 3);
  } else {
    ZxValue path = zx_mesh_challenge_path(r, identity_values[0]);
    ZxValue accept = zx_mesh_header(r, "Accept", zx_utf8(r, "application/json"));
    send_login_request(r, state, path, "GET", zx_array(r, &accept, 1), zx_utf8(r, ""),
                       4095);
  }
  const char *result_fields[] = {"poll", "cancel"};
  ZxValue result[] = {zx_native_closure(r, poll_login, &state, 1),
                      zx_native_closure(r, cancel_login, &state, 1)};
  r->roots = roots.parent;
  return zx_mesh_object(r, result_fields, result, 2);
}

void zx_mesh_register_login(ZxRuntime *r) {
  zx_register_native(r, "mesh.accountIdentity", account_identity);
  zx_register_native(r, "mesh.loginBody", login_body);
  zx_register_native(r, "mesh.challengePath", challenge_path);
  zx_register_native(r, "mesh.twoFactorCode", two_factor_code);
  zx_register_native(r, "mesh.normalizeTwoFactorCode", normalize_code);
  zx_register_native(r, "mesh.prepareLogin", zx_mesh_prepare_login);
  zx_register_native(r, "mesh.twoFactorRejection", factor_rejection);
  zx_register_native(r, "mesh.acceptLogin", zx_mesh_accept_login);
  zx_register_native(r, "mesh.sessionValid", session_valid);
  zx_register_native(r, "mesh.startLogin", zx_mesh_start_login);
}
