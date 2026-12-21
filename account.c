#include "wire.h"
#include "json-wire.h"

static const char delete_path[] = "/api/v1/account/delete";
static const char json[] = "application/json";

enum { DEFAULT_TIMEOUT = 15000, DEFAULT_REPLY_MAX = 4095 };

static int integer_between(ZxValue value, double min, double max) {
  return value.type == ZX_NUMBER && value.number >= min && value.number <= max &&
         floor(value.number) == value.number;
}

static ZxValue default_value(ZxValue value, ZxValue fallback) {
  return value.type == ZX_VOID || value.type == ZX_NULL ? fallback : value;
}

static ZxValue json_body(ZxRuntime *r, const char *const *keys, const ZxValue *values,
                         size_t count, size_t limit) {
  ZxValue body = zx_mesh_json_write(r, zx_mesh_object(r, keys, values, count));
  if (!zx_mesh_utf8_under(r, body, limit)) {
    return zx_void();
  }
  // The writer returns a fresh string. Preserve the original uppercase control escapes.
  uint16_t *text = body.heap->text;
  size_t length = body.heap->length;
  for (size_t i = 0; i + 1 < length; i++) {
    if (text[i] == '\\' && ++i + 4 < length && text[i] == 'u' && text[i + 1] == '0' &&
        text[i + 2] == '0') {
      for (size_t digit = i + 3; digit <= i + 4; digit++) {
        if (text[digit] >= 'a' && text[digit] <= 'f') {
          text[digit] -= 'a' - 'A';
        }
      }
      i += 4;
    }
  }
  return body;
}

static ZxValue delete_body(ZxRuntime *r, ZxValue account, ZxValue public_key) {
  if (!zx_mesh_hex(account, 64) || public_key.type != ZX_STRING ||
      !public_key.heap->length || public_key.heap->length >= 4096) {
    return zx_void();
  }
  const char *keys[] = {"user_id_hash", "public_key"};
  ZxValue values[] = {account, public_key};
  return json_body(r, keys, values, 2, 4096);
}

static ZxValue two_factor_body(ZxRuntime *r, ZxValue code, ZxValue revoke) {
  if (code.type != ZX_STRING || code.heap->length >= 256) {
    return zx_void();
  }
  const char *keys[] = {"code", "revoke_other_sessions"};
  ZxValue values[] = {code, zx_boolean(1)};
  return json_body(r, keys, values, zx_truth(revoke) ? 2 : 1, 256);
}

static ZxValue native_delete_body(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                  size_t n) {
  (void)self;
  return n < 2 ? zx_void() : delete_body(r, a[0], a[1]);
}

static ZxValue native_two_factor_body(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                      size_t n) {
  (void)self;
  return n ? two_factor_body(r, a[0], n > 1 ? a[1] : zx_void()) : zx_void();
}

static ZxValue prepare_delete(ZxRuntime *r, ZxValue account, ZxValue public_key,
                              ZxValue challenge, ZxValue sign, ZxValue two_factor) {
  if (!zx_mesh_utf8_under(r, challenge, DEFAULT_REPLY_MAX + 1)) {
    return zx_mesh_result(r, 0, "code", zx_number(4));
  }
  ZxValue decoded = zx_mesh_decode_object(r, challenge);
  ZxValue nonce = zx_mesh_field(r, decoded, "nonce");
  if (!zx_mesh_hex(nonce, 64)) {
    return zx_mesh_result(r, 0, "code", zx_number(4));
  }
  ZxValue body = delete_body(r, account, public_key);
  if (body.type == ZX_VOID || !zx_mesh_two_factor_code(two_factor)) {
    return zx_mesh_result(r, 0, "code", zx_number(3));
  }
  ZxValue input = zx_mesh_signed_post(r, delete_path, body, nonce);
  ZxValue keep[] = {body, input, sign, account, two_factor};
  ZxRoots root = {r->roots, keep, sizeof keep / sizeof *keep};
  r->roots = &root;
  ZxValue signature = zx_call(r, sign, &input, 1);
  r->roots = root.parent;
  if (!zx_mesh_hex(signature, 4840)) {
    return zx_mesh_result(r, 0, "code", zx_number(5));
  }
  ZxValue accept = zx_utf8(r, json);
  ZxValue headers[5] = {zx_mesh_header(r, "Accept", accept),
                        zx_mesh_header(r, "Content-Type", accept),
                        zx_mesh_header(r, "X-Mesh-User", account),
                        zx_mesh_header(r, "X-Mesh-Signature", signature)};
  size_t count = 4;
  if (two_factor.heap->length) {
    headers[count++] = zx_mesh_header(r, "X-Mesh-2FA", two_factor);
  }
  const char *keys[] = {"ok", "body", "headers"};
  ZxValue values[] = {zx_boolean(1), body, zx_array(r, headers, count)};
  return zx_mesh_object(r, keys, values, 3);
}

static ZxValue native_prepare_delete(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                     size_t n) {
  (void)self;
  if (n < 4) {
    return zx_mesh_result(r, 0, "code", zx_number(4));
  }
  ZxValue code = n > 4 && a[4].type != ZX_VOID ? a[4] : zx_utf8(r, "");
  return prepare_delete(r, a[0], a[1], a[2], a[3], code);
}

static ZxValue scope_value(ZxRuntime *r, ZxValue origin, ZxValue account,
                           ZxValue client) {
  const char *keys[] = {"origin", "accountId", "clientId"};
  ZxValue values[] = {origin, account, client};
  return zx_mesh_object(r, keys, values, 3);
}

static ZxValue request_value(ZxRuntime *r, ZxValue origin, ZxValue path,
                             const char *method, ZxValue headers, ZxValue body,
                             ZxValue timeout, ZxValue max_bytes) {
  const char *keys[] = {"url", "method", "headers", "body", "timeout", "maxBytes"};
  ZxValue values[] = {zx_binary(r, 0, origin, path),
                      zx_utf8(r, method),
                      headers,
                      body,
                      timeout,
                      max_bytes};
  return zx_mesh_object(r, keys, values, 6);
}

static void state_set(ZxRuntime *r, ZxValue state, const char *key, ZxValue value) {
  zx_set(r, state, zx_utf8(r, key), value);
}

static ZxValue finish(ZxRuntime *r, ZxValue state, ZxValue result) {
  state_set(r, state, "prepare", zx_void());
  state_set(r, state, "final", result);
  return result;
}

static ZxValue error_result(ZxRuntime *r, ZxValue scope, ZxValue code,
                            ZxValue transport, ZxValue status, ZxValue body) {
  const char *keys[] = {"state", "scope", "code", "transport", "status", "body"};
  ZxValue values[] = {zx_utf8(r, "error"), scope, code, transport, status, body};
  return zx_mesh_object(r, keys, values, 6);
}

static ZxValue fail(ZxRuntime *r, ZxValue state, int code, const char *transport,
                    ZxValue status, ZxValue body) {
  return finish(r, state,
                error_result(r, zx_mesh_field(r, state, "scope"), zx_number(code),
                             zx_utf8(r, transport), status, body));
}

static ZxValue fail_code(ZxRuntime *r, ZxValue state, int code) {
  return fail(r, state, code, "", zx_number(0), zx_utf8(r, ""));
}

static int challenge_stage(ZxValue stage) {
  return zx_mesh_text_is(stage, "challenge");
}

static ZxValue transport_error(ZxRuntime *r, ZxValue state, ZxValue reply, int code) {
  ZxValue reason = zx_mesh_text_is(zx_mesh_field(r, reply, "state"), "error")
                       ? zx_mesh_field(r, reply, "error")
                       : zx_utf8(r, "protocol");
  return finish(r, state,
                error_result(r, zx_mesh_field(r, state, "scope"), zx_number(code),
                             reason, zx_number(0), zx_utf8(r, "")));
}

static ZxValue pending(ZxRuntime *r, ZxValue state) {
  const char *keys[] = {"state", "stage"};
  ZxValue values[] = {zx_utf8(r, "pending"), zx_mesh_field(r, state, "stage")};
  return zx_mesh_object(r, keys, values, 2);
}

static void send(ZxRuntime *r, ZxValue state, ZxValue request) {
  state_set(r, state, "maxBytes", zx_mesh_field(r, request, "maxBytes"));
  ZxValue reply = zx_mesh_transport_call(r, state, "start", request);
  ZxValue id = zx_mesh_field(r, reply, "id");
  int settled = zx_mesh_field(r, state, "final").type != ZX_VOID;
  if (zx_mesh_text_is(zx_mesh_field(r, reply, "state"), "started") &&
      integer_between(id, 1, 2147483647)) {
    if (settled) {
      zx_mesh_transport_call(r, state, "cancel", id);
    } else {
      state_set(r, state, "id", id);
    }
  } else if (!settled) {
    int code = challenge_stage(zx_mesh_field(r, state, "stage")) ? 4 : 6;
    transport_error(r, state, reply, code);
  }
}

static ZxValue continue_deletion(ZxRuntime *r, ZxValue state, ZxValue status,
                                 ZxValue body) {
  if (status.number != 200) {
    return fail(r, state, status.number == 401 ? 7 : 4, "", status, zx_utf8(r, ""));
  }
  ZxValue prepare = zx_mesh_field(r, state, "prepare");
  if (prepare.type == ZX_VOID) {
    return fail_code(r, state, 5);
  }
  ZxRoots root = {r->roots, &prepare, 1};
  r->roots = &root;
  state_set(r, state, "prepare", zx_void());
  ZxValue scope = zx_mesh_field(r, state, "scope");
  ZxValue result = prepare_delete(
      r, zx_mesh_field(r, scope, "accountId"), zx_mesh_field(r, prepare, "publicKey"),
      body, zx_mesh_field(r, prepare, "sign"), zx_mesh_field(r, prepare, "twoFactor"));
  r->roots = root.parent;
  ZxValue final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  if (!zx_truth(zx_mesh_field(r, result, "ok"))) {
    return fail_code(r, state, (int)zx_mesh_field(r, result, "code").number);
  }
  ZxValue request = request_value(
      r, zx_mesh_field(r, scope, "origin"), zx_utf8(r, delete_path), "POST",
      zx_mesh_field(r, result, "headers"), zx_mesh_field(r, result, "body"),
      zx_mesh_field(r, prepare, "timeout"), zx_number(DEFAULT_REPLY_MAX));
  state_set(r, state, "stage", zx_utf8(r, "delete"));
  send(r, state, request);
  final = zx_mesh_field(r, state, "final");
  return final.type == ZX_VOID ? pending(r, state) : final;
}

static ZxValue poll_account(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)a;
  (void)n;
  ZxValue state = self.heap->items[0];
  ZxValue final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue reply =
      zx_mesh_transport_call(r, state, "poll", zx_mesh_field(r, state, "id"));
  final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue phase = zx_mesh_field(r, reply, "state");
  if (zx_mesh_text_is(phase, "pending")) {
    return pending(r, state);
  }
  state_set(r, state, "id", zx_number(0));
  ZxValue stage = zx_mesh_field(r, state, "stage");
  int challenge = challenge_stage(stage);
  int code = challenge ? 4 : 6;
  if (!zx_mesh_text_is(phase, "done")) {
    return transport_error(r, state, reply, code);
  }
  ZxValue status = zx_mesh_field(r, reply, "status");
  ZxValue body = zx_mesh_field(r, reply, "body");
  if (!integer_between(status, 200, 599)) {
    return fail(r, state, code, "protocol", zx_number(0), zx_utf8(r, ""));
  }
  size_t limit = (size_t)zx_mesh_field(r, state, "maxBytes").number;
  if (!zx_mesh_utf8_under(r, body, limit + 1)) {
    return fail(r, state, code, "size", status, zx_utf8(r, ""));
  }
  if (challenge) {
    return continue_deletion(r, state, status, body);
  }
  int request = zx_mesh_text_is(stage, "request");
  if (status.number < 300) {
    const char *keys[] = {"state", "scope", "code", "status", "body"};
    ZxValue values[] = {zx_utf8(r, "ready"), zx_mesh_field(r, state, "scope"),
                        zx_number(0), status, request ? body : zx_utf8(r, "")};
    return finish(r, state, zx_mesh_object(r, keys, values, 5));
  }
  if (request) {
    return fail(r, state, status.number == 401 ? 7 : 6, "", status, body);
  }
  if (status.number == 401) {
    ZxValue decoded = zx_mesh_decode_object(r, body);
    int two_factor =
        zx_mesh_text_is(zx_mesh_field(r, decoded, "error"), "2fa_required");
    return fail(r, state, two_factor ? 8 : 7, "", status, zx_utf8(r, ""));
  }
  return fail(r, state, status.number == 403 ? 7 : 6, "", status, zx_utf8(r, ""));
}

static ZxValue cancel_account(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)a;
  (void)n;
  ZxValue state = self.heap->items[0];
  ZxValue final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue id = zx_mesh_field(r, state, "id");
  state_set(r, state, "id", zx_number(0));
  const char *keys[] = {"state", "scope", "code"};
  ZxValue values[] = {zx_utf8(r, "cancelled"), zx_mesh_field(r, state, "scope"),
                      zx_number(6)};
  ZxValue result = finish(r, state, zx_mesh_object(r, keys, values, 3));
  if (zx_truth(id)) {
    zx_mesh_transport_call(r, state, "cancel", id);
  }
  return result;
}

static ZxValue operation(ZxRuntime *r, ZxValue scope, ZxValue transport,
                         ZxValue request, ZxValue prepare, int rejected) {
  const char *keys[] = {"scope", "transport", "prepare", "stage", "id"};
  ZxValue values[] = {scope, transport, prepare,
                      zx_utf8(r, prepare.type == ZX_VOID ? "request" : "challenge"),
                      zx_number(0)};
  ZxValue state = zx_mesh_object(r, keys, values, 5);
  ZxRoots root = {r->roots, &state, 1};
  r->roots = &root;
  if (rejected) {
    fail_code(r, state, rejected);
  } else {
    send(r, state, request);
  }
  const char *methods[] = {"poll", "cancel"};
  ZxValue closures[] = {zx_native_closure(r, poll_account, &state, 1),
                        zx_native_closure(r, cancel_account, &state, 1)};
  r->roots = root.parent;
  return zx_mesh_object(r, methods, closures, 2);
}

static ZxValue reject(ZxRuntime *r, ZxValue scope, int code) {
  return operation(r, scope, zx_void(), zx_void(), zx_void(), code);
}

static ZxValue start_deletion(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  if (n < 2) {
    return zx_void();
  }
  ZxValue identity = zx_mesh_field(r, a[0], "identity");
  ZxValue account = zx_mesh_field(r, identity, "accountId");
  ZxValue client = zx_mesh_field(r, identity, "clientId");
  ZxValue origin = zx_mesh_node_origin(r, zx_mesh_field(r, a[0], "origin"));
  ZxValue scope = scope_value(r, origin, account, client);
  if (origin.type != ZX_STRING || !origin.heap->length || origin.heap->length >= 512) {
    return reject(r, scope, 1);
  }
  ZxValue path = zx_mesh_challenge_path(r, account);
  if (path.type == ZX_VOID) {
    return reject(r, scope, 2);
  }
  ZxValue code = default_value(zx_mesh_field(r, a[0], "twoFactor"), zx_utf8(r, ""));
  ZxValue timeout =
      default_value(zx_mesh_field(r, a[0], "timeout"), zx_number(DEFAULT_TIMEOUT));
  if (!zx_mesh_two_factor_code(code) || !integer_between(timeout, 1, 120000)) {
    return reject(r, scope, 3);
  }
  const char *keys[] = {"publicKey", "sign", "twoFactor", "timeout"};
  ZxValue values[] = {zx_mesh_field(r, identity, "publicKey"),
                      zx_mesh_field(r, a[0], "sign"), code, timeout};
  ZxValue prepare = zx_mesh_object(r, keys, values, 4);
  ZxValue accept = zx_mesh_header(r, "Accept", zx_utf8(r, json));
  ZxValue request =
      request_value(r, origin, path, "GET", zx_array(r, &accept, 1), zx_utf8(r, ""),
                    timeout, zx_number(DEFAULT_REPLY_MAX));
  return operation(r, scope, a[1], request, prepare, 0);
}

static int client_valid(ZxValue client) {
  if (client.type != ZX_STRING || !client.heap->length || client.heap->length > 8192) {
    return 0;
  }
  for (size_t i = 0; i < client.heap->length; i++) {
    uint16_t code = client.heap->text[i];
    if (code != 9 && (code < 32 || code > 126)) {
      return 0;
    }
  }
  return 1;
}

static int same_text(ZxValue a, ZxValue b) {
  return a.type == ZX_STRING && b.type == ZX_STRING &&
         a.heap->length == b.heap->length &&
         memcmp(a.heap->text, b.heap->text, a.heap->length * sizeof *a.heap->text) == 0;
}

static ZxValue account_action(ZxRuntime *r, ZxValue action, const char **path,
                              const char **method) {
  ZxValue kind = zx_mesh_field(r, action, "kind");
  *method = "POST";
  if (zx_mesh_text_is(kind, "two-factor-status")) {
    *path = "/api/v1/account/2fa";
    *method = "GET";
    return zx_utf8(r, "");
  }
  if (zx_mesh_text_is(kind, "two-factor-setup")) {
    *path = "/api/v1/account/2fa/totp/setup";
    return zx_utf8(r, "{}");
  }
  ZxValue revoke = zx_mesh_field(r, action, "revokeOtherSessions");
  if (zx_mesh_text_is(kind, "two-factor-confirm")) {
    *path = "/api/v1/account/2fa/totp/confirm";
  } else if (zx_mesh_text_is(kind, "two-factor-disable")) {
    *path = "/api/v1/account/2fa/disable";
  } else if (zx_mesh_text_is(kind, "two-factor-recovery")) {
    *path = "/api/v1/account/2fa/recovery/regenerate";
    revoke = zx_boolean(0);
  } else {
    return zx_void();
  }
  return two_factor_body(r, zx_mesh_field(r, action, "code"), revoke);
}

static ZxValue start_account(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  if (n < 3) {
    return zx_void();
  }
  ZxValue account = zx_mesh_field(r, a[0], "accountId");
  ZxValue client = zx_mesh_field(r, a[0], "clientId");
  ZxValue origin = zx_mesh_node_origin(r, zx_mesh_field(r, a[0], "origin"));
  ZxValue scope = scope_value(r, origin, account, client);
  if (origin.type != ZX_STRING || !origin.heap->length || origin.heap->length >= 512) {
    return reject(r, scope, 1);
  }
  ZxValue session = zx_mesh_field(r, a[0], "session");
  if (!zx_mesh_hex(account, 64) ||
      !same_text(origin, zx_mesh_field(r, session, "origin")) ||
      !same_text(account, zx_mesh_field(r, session, "accountId")) ||
      !same_text(client, zx_mesh_field(r, session, "clientId"))) {
    return reject(r, scope, 2);
  }
  ZxValue timeout =
      default_value(zx_mesh_field(r, a[0], "timeout"), zx_number(DEFAULT_TIMEOUT));
  ZxValue max_bytes =
      default_value(zx_mesh_field(r, a[0], "maxBytes"), zx_number(DEFAULT_REPLY_MAX));
  if (!client_valid(client) || !integer_between(timeout, 1, 120000) ||
      !integer_between(max_bytes, 1, 5242880)) {
    return reject(r, scope, 3);
  }
  const char *path = NULL;
  const char *method;
  ZxValue body = account_action(r, a[1], &path, &method);
  if (!path || body.type == ZX_VOID) {
    return reject(r, scope, 3);
  }
  ZxValue stored = zx_mesh_field(r, session, "value");
  const char *keys[] = {"token", "loginTime", "expiresAt"};
  ZxValue values[] = {zx_mesh_field(r, stored, "token"),
                      zx_mesh_field(r, stored, "loginTime"),
                      zx_mesh_field(r, stored, "expiresAt")};
  ZxValue value = zx_mesh_object(r, keys, values, 3);
  ZxValue keep[] = {value, scope, body};
  ZxRoots root = {r->roots, keep, sizeof keep / sizeof *keep};
  r->roots = &root;
  ZxValue now = zx_call(r, zx_mesh_field(r, a[0], "now"), NULL, 0);
  r->roots = root.parent;
  if (!zx_mesh_session_valid(r, value, now)) {
    return reject(r, scope, 7);
  }
  ZxValue bearer = zx_binary(r, 0, zx_utf8(r, "Bearer "), values[0]);
  ZxValue accept = zx_utf8(r, json);
  ZxValue headers[] = {zx_mesh_header(r, "X-Mesh-User", account),
                       zx_mesh_header(r, "X-Mesh-Client", client),
                       zx_mesh_header(r, "Authorization", bearer),
                       zx_mesh_header(r, "Accept", accept),
                       zx_mesh_header(r, "Content-Type", accept)};
  ZxValue request = request_value(r, origin, zx_utf8(r, path), method,
                                  zx_array(r, headers, body.heap->length ? 5 : 4), body,
                                  timeout, max_bytes);
  return operation(r, scope, a[2], request, zx_void(), 0);
}

void zx_mesh_register_account(ZxRuntime *r) {
  zx_register_native(r, "mesh.buildDeleteBody", native_delete_body);
  zx_register_native(r, "mesh.buildTwoFactorActionBody", native_two_factor_body);
  zx_register_native(r, "mesh.prepareDelete", native_prepare_delete);
  zx_register_native(r, "mesh.startDeletion", start_deletion);
  zx_register_native(r, "mesh.startAccount", start_account);
}
