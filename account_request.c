#include "ziran_mesh.h"
#include "wire.h"
#include "zx/heap.h"

static const char json_type[] = "application/json";

enum { REQUEST_TIMEOUT = 15000, REQUEST_REPLY_MAX = 1023, PATH_MAX_LENGTH = 255 };

// Raw equality: strings by content, other heap values by identity.
static int raw_same(ZxValue a, ZxValue b) {
  if (a.type != b.type) {
    return 0;
  }
  switch (a.type) {
  case ZX_VOID:
  case ZX_NULL:
    return 1;
  case ZX_BOOLEAN:
  case ZX_NUMBER:
    return a.number == b.number;
  case ZX_STRING:
    return a.heap->length == b.heap->length &&
           !memcmp(a.heap->text, b.heap->text, a.heap->length * sizeof(uint16_t));
  default:
    return a.heap == b.heap;
  }
}

static int plain_text(ZxValue value) {
  if (value.type != ZX_STRING || !value.heap->length) {
    return 0;
  }
  for (size_t i = 0; i < value.heap->length; i++) {
    uint16_t c = value.heap->text[i];
    if (c < 33 || c >= 127 || c == '"' || c == '\\') {
      return 0;
    }
  }
  return 1;
}

static int integer_limit(ZxValue value, double maximum) {
  return value.type == ZX_NUMBER && value.number >= 1 && value.number <= maximum &&
         floor(value.number) == value.number;
}

static int method_valid(ZxValue method) {
  return zx_mesh_text_is(method, "GET") || zx_mesh_text_is(method, "POST") ||
         zx_mesh_text_is(method, "PUT") || zx_mesh_text_is(method, "DELETE");
}

static int url_word(uint16_t c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
         c == '_' || c == '.' || c == '-';
}

static int query_valid(const uint16_t *text, size_t length) {
  size_t i = 0;
  while (i < length) {
    size_t key = i;
    while (i < length && url_word(text[i])) {
      i++;
    }
    if (i == key || i == length || text[i++] != '=') {
      return 0;
    }
    size_t value = i;
    while (i < length && url_word(text[i])) {
      i++;
    }
    if (i == value) {
      return 0;
    }
    if (i == length) {
      return 1;
    }
    if (text[i++] != '&') {
      return 0;
    }
  }
  return 0;
}

static int path_valid(ZxValue path, int allow_query) {
  if (path.type != ZX_STRING || path.heap->length > PATH_MAX_LENGTH ||
      !zx_mesh_match(path.heap->text, path.heap->length, "/api/v1/") ||
      path.heap->length == 8) {
    return 0;
  }
  for (size_t i = 0; i < path.heap->length; i++) {
    uint16_t c = path.heap->text[i];
    if (c == '?') {
      return allow_query && i > 8 &&
             query_valid(path.heap->text + i + 1, path.heap->length - i - 1);
    }
    if (!url_word(c) && c != '/') {
      return 0;
    }
    if (c == '.' && i && path.heap->text[i - 1] == '.') {
      return 0;
    }
  }
  return 1;
}

static ZxValue first_number(ZxRuntime *r, ZxValue primary, ZxValue fallback,
                            const char *key, int value) {
  ZxValue chosen = zx_mesh_field(r, primary, key);
  if (chosen.type == ZX_VOID || chosen.type == ZX_NULL) {
    chosen = zx_mesh_field(r, fallback, key);
  }
  return chosen.type == ZX_VOID || chosen.type == ZX_NULL ? zx_number(value) : chosen;
}

static void put(ZxRuntime *r, ZxValue state, const char *name, ZxValue value) {
  zx_set(r, state, zx_utf8(r, name), value);
}

static int reward(ZxRuntime *r, ZxValue state) {
  return zx_truth(zx_mesh_field(r, state, "reward"));
}

static ZxValue host_call(ZxRuntime *r, ZxValue state, const char *name) {
  ZxValue host = zx_mesh_field(r, state, "transport");
  return zx_call(r, zx_mesh_field(r, host, name), NULL, 0);
}

static ZxValue finish(ZxRuntime *r, ZxValue state, ZxValue result) {
  put(r, state, "sign", zx_void());
  put(r, state, "final", result);
  zx_mesh_transport_call(r, state, "rememberResult", result);
  return result;
}

static ZxValue fail_response(ZxRuntime *r, ZxValue state, ZxValue code, ZxValue reason,
                             double status, ZxValue body) {
  if (reward(r, state)) {
    const char *keys[] = {"state", "scope", "code", "transport"};
    ZxValue values[] = {zx_utf8(r, "error"), zx_mesh_field(r, state, "scope"), code,
                        reason};
    return finish(r, state, zx_mesh_object(r, keys, values, 4));
  }
  const char *keys[] = {"state", "scope", "code", "status", "transport", "body"};
  ZxValue values[] = {zx_utf8(r, "error"),
                      zx_mesh_field(r, state, "scope"),
                      code,
                      zx_number(status),
                      reason,
                      body};
  return finish(r, state,
                zx_mesh_object(r, keys, values, body.type == ZX_STRING ? 6 : 5));
}

static ZxValue fail_status(ZxRuntime *r, ZxValue state, ZxValue code, ZxValue reason,
                           double status) {
  return fail_response(r, state, code, reason, status, zx_void());
}

static ZxValue fail(ZxRuntime *r, ZxValue state, ZxValue code, ZxValue reason) {
  return fail_status(r, state, code, reason, 0);
}

static ZxValue fail_code(ZxRuntime *r, ZxValue state, int code) {
  return fail(r, state, zx_number(code), zx_utf8(r, ""));
}

static ZxValue transport_failure(ZxRuntime *r, ZxValue state, ZxValue reply) {
  ZxValue stage = zx_mesh_field(r, state, "stage");
  ZxValue reason = zx_mesh_text_is(zx_mesh_field(r, reply, "state"), "error")
                       ? zx_mesh_field(r, reply, "error")
                       : zx_utf8(r, "protocol");
  return fail(r, state, zx_number(zx_mesh_text_is(stage, "challenge") ? 4 : 6), reason);
}

static ZxValue pending(ZxRuntime *r, ZxValue state) {
  const char *keys[] = {"state", "stage"};
  ZxValue values[] = {zx_utf8(r, "pending"), zx_mesh_field(r, state, "stage")};
  return zx_mesh_object(r, keys, values, 2);
}

static ZxValue after_send(ZxRuntime *r, ZxValue state) {
  ZxValue final = zx_mesh_field(r, state, "final");
  return final.type == ZX_VOID ? pending(r, state) : final;
}

static void send(ZxRuntime *r, ZxValue state, ZxValue path, ZxValue method,
                 ZxValue headers, ZxValue body, ZxValue max_bytes) {
  ZxValue scope = zx_mesh_field(r, state, "scope");
  ZxValue origin = zx_mesh_field(r, scope, "origin");
  const char *keys[] = {"url", "method", "headers", "body", "timeout", "maxBytes"};
  ZxValue values[] = {zx_binary(r, 0, origin, path),      method,   headers, body,
                      zx_mesh_field(r, state, "timeout"), max_bytes};
  ZxValue reply =
      zx_mesh_transport_call(r, state, "start", zx_mesh_object(r, keys, values, 6));
  ZxValue id = zx_mesh_field(r, reply, "id");
  if (zx_mesh_text_is(zx_mesh_field(r, reply, "state"), "started") &&
      integer_limit(id, 2147483647.0)) {
    put(r, state, "id", id);
  } else {
    transport_failure(r, state, reply);
  }
}

static void clear_session(ZxRuntime *r, ZxValue state) {
  zx_mesh_transport_call(r, state, "writeSession", zx_mesh_empty_session(r));
}

static void challenge(ZxRuntime *r, ZxValue state) {
  clear_session(r, state);
  ZxValue account = zx_mesh_field(r, zx_mesh_field(r, state, "scope"), "accountId");
  ZxValue path = zx_mesh_challenge_path(r, account);
  if (path.type == ZX_VOID) {
    fail_code(r, state, 2);
    return;
  }
  put(r, state, "stage", zx_utf8(r, "challenge"));
  ZxValue header = zx_mesh_header(r, "Accept", zx_utf8(r, json_type));
  send(r, state, path, zx_utf8(r, "GET"), zx_array(r, &header, 1), zx_utf8(r, ""),
       zx_number(4095));
}

static void bearer(ZxRuntime *r, ZxValue state) {
  ZxValue body = zx_mesh_field(r, state, "body");
  if (body.type != ZX_STRING) {
    fail_code(r, state, 3);
    return;
  }
  put(r, state, "stage", zx_utf8(r, "bearer"));
  ZxValue bound = host_call(r, state, "readSession");
  ZxValue token = zx_mesh_field(r, zx_mesh_field(r, bound, "value"), "token");
  ZxValue scope = zx_mesh_field(r, state, "scope"), json = zx_utf8(r, json_type);
  ZxValue headers[] = {
      zx_mesh_header(r, "X-Mesh-User", zx_mesh_field(r, scope, "accountId")),
      zx_mesh_header(r, "X-Mesh-Client", zx_mesh_field(r, scope, "clientId")),
      zx_mesh_header(r, "Authorization", zx_binary(r, 0, zx_utf8(r, "Bearer "), token)),
      zx_mesh_header(r, "Accept", json), zx_mesh_header(r, "Content-Type", json)};
  size_t count = body.heap->length ? 5 : 4;
  send(r, state, zx_mesh_field(r, state, "path"), zx_mesh_field(r, state, "method"),
       zx_array(r, headers, count), body, zx_mesh_field(r, state, "maxBytes"));
}

static ZxValue challenge_done(ZxRuntime *r, ZxValue state, ZxValue status,
                              ZxValue body) {
  if (status.type != ZX_NUMBER || status.number != 200) {
    int code = status.type == ZX_NUMBER && status.number == 401 ? 7 : 4;
    return fail_status(r, state, zx_number(code), zx_utf8(r, ""),
                       status.type == ZX_NUMBER ? status.number : 0);
  }
  ZxValue args[] = {zx_mesh_field(r, state, "identity"), body,
                    zx_mesh_field(r, state, "sign")};
  if (args[2].type == ZX_VOID) {
    return fail_code(r, state, 5);
  }
  ZxRoots roots = {r->roots, args, 3};
  r->roots = &roots;
  ZxValue prepared = zx_mesh_prepare_login(r, zx_void(), args, 3);
  r->roots = roots.parent;
  put(r, state, "sign", zx_void());
  if (!zx_truth(zx_mesh_field(r, prepared, "ok"))) {
    return fail(r, state, zx_mesh_field(r, prepared, "code"), zx_utf8(r, ""));
  }
  put(r, state, "stage", zx_utf8(r, "login"));
  send(r, state, zx_utf8(r, "/api/v1/sync/login"), zx_utf8(r, "POST"),
       zx_mesh_field(r, prepared, "headers"), zx_mesh_field(r, prepared, "body"),
       zx_number(8191));
  return after_send(r, state);
}

static ZxValue login_done(ZxRuntime *r, ZxValue state, ZxValue status, ZxValue body) {
  ZxValue args[] = {status, body, zx_mesh_field(r, state, "now")};
  ZxValue accepted = zx_mesh_accept_login(r, zx_void(), args, 3);
  if (zx_mesh_text_is(zx_mesh_field(r, accepted, "state"), "error")) {
    return fail_status(r, state, zx_mesh_field(r, accepted, "code"), zx_utf8(r, ""),
                       status.type == ZX_NUMBER ? status.number : 0);
  }
  zx_mesh_transport_call(r, state, "writeSession",
                         zx_mesh_field(r, accepted, "session"));
  bearer(r, state);
  return after_send(r, state);
}

static ZxValue ready(ZxRuntime *r, ZxValue state, ZxValue status, ZxValue body) {
  if (reward(r, state)) {
    const char *keys[] = {"state", "scope", "status", "claim", "body"};
    ZxValue values[] = {zx_utf8(r, "ready"), zx_mesh_field(r, state, "scope"), status,
                        zx_mesh_parse_reward_claim(r, body), body};
    return finish(r, state, zx_mesh_object(r, keys, values, 5));
  }
  const char *keys[] = {"state", "scope", "status", "body"};
  ZxValue values[] = {zx_utf8(r, "ready"), zx_mesh_field(r, state, "scope"), status,
                      body};
  return finish(r, state, zx_mesh_object(r, keys, values, 4));
}

static ZxValue poll_request(ZxRuntime *r, ZxValue self, const ZxValue *args,
                            size_t count) {
  (void)args;
  (void)count;
  ZxValue state = self.heap->items[0], final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue reply =
      zx_mesh_transport_call(r, state, "poll", zx_mesh_field(r, state, "id"));
  ZxValue phase = zx_mesh_field(r, reply, "state");
  if (zx_mesh_text_is(phase, "pending")) {
    return pending(r, state);
  }
  put(r, state, "id", zx_number(0));
  if (!zx_mesh_text_is(phase, "done")) {
    return transport_failure(r, state, reply);
  }
  ZxValue stage = zx_mesh_field(r, state, "stage");
  ZxValue status = zx_mesh_field(r, reply, "status"),
          body = zx_mesh_field(r, reply, "body");
  if (zx_mesh_text_is(stage, "challenge")) {
    return challenge_done(r, state, status, body);
  }
  if (zx_mesh_text_is(stage, "login")) {
    return login_done(r, state, status, body);
  }
  if (status.type == ZX_NUMBER && status.number >= 200 && status.number < 300) {
    return ready(r, state, status, body);
  }
  if (status.type == ZX_NUMBER && status.number == 401) {
    clear_session(r, state);
    if (!zx_truth(zx_mesh_field(r, state, "retried"))) {
      put(r, state, "retried", zx_boolean(1));
      challenge(r, state);
      return after_send(r, state);
    }
    return fail_status(r, state, zx_number(7), zx_utf8(r, ""), 401);
  }
  return fail_response(r, state, zx_number(6), zx_utf8(r, ""),
                       status.type == ZX_NUMBER ? status.number : 0, body);
}

static ZxValue cancel_request(ZxRuntime *r, ZxValue self, const ZxValue *args,
                              size_t count) {
  (void)args;
  (void)count;
  ZxValue state = self.heap->items[0], final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue id = zx_mesh_field(r, state, "id");
  put(r, state, "id", zx_number(0));
  const char *keys[] = {"state", "scope", "code"};
  ZxValue values[] = {zx_utf8(r, "cancelled"), zx_mesh_field(r, state, "scope"),
                      zx_number(6)};
  finish(r, state, zx_mesh_object(r, keys, values, 3));
  if (zx_truth(id)) {
    zx_mesh_transport_call(r, state, "cancel", id);
  }
  return zx_mesh_field(r, state, "final");
}

ZxValue zx_mesh_start_account_operation(ZxRuntime *r, ZxValue options, ZxValue request,
                                        ZxValue host, int is_reward) {
  ZxValue source = zx_mesh_field(r, options, "identity");
  ZxValue origin = zx_mesh_node_origin(r, zx_mesh_field(r, options, "origin"));
  ZxValue account = zx_mesh_field(r, source, "accountId");
  ZxValue client = zx_mesh_field(r, source, "clientId");
  const char *identity_keys[] = {"accountId", "publicKey", "clientId", "restore"};
  ZxValue identity[] = {account, zx_mesh_field(r, source, "publicKey"), client,
                        zx_mesh_field(r, source, "restore")};
  const char *scope_keys[] = {"origin", "accountId", "clientId"};
  ZxValue scope[] = {origin, account, client};
  ZxValue timeout = first_number(r, request, options, "timeout", REQUEST_TIMEOUT);
  ZxValue max_bytes = first_number(r, request, options, "maxBytes", REQUEST_REPLY_MAX);
  ZxValue method = zx_mesh_field(r, request, "method"),
          path = zx_mesh_field(r, request, "path");
  const char *keys[] = {"scope", "identity", "timeout", "maxBytes", "transport",
                        "id",    "stage",    "method",  "path",     "reward"};
  ZxValue values[] = {zx_mesh_object(r, scope_keys, scope, 3),
                      zx_mesh_object(r, identity_keys, identity, 4),
                      timeout,
                      max_bytes,
                      host,
                      zx_number(0),
                      zx_utf8(r, "challenge"),
                      method,
                      path,
                      zx_boolean(is_reward)};
  ZxValue state = zx_mesh_object(r, keys, values, 10);
  ZxValue held[] = {state, request};
  ZxRoots roots = {r->roots, held, 2};
  r->roots = &roots;
  ZxValue now = host_call(r, state, "now");
  put(r, state, "now", now);
  ZxValue body = zx_mesh_field(r, request, "body");
  put(r, state, "body", body);
  put(r, state, "sign", host_call(r, state, "readSigner"));
  if (!origin.heap->length || origin.heap->length >= 512) {
    fail_code(r, state, 1);
  } else if (!zx_mesh_hex(account, 64)) {
    fail_code(r, state, 2);
  } else {
    ZxValue bound = host_call(r, state, "readSession");
    if (!raw_same(origin, zx_mesh_field(r, bound, "origin")) ||
        !raw_same(account, zx_mesh_field(r, bound, "accountId")) ||
        !raw_same(client, zx_mesh_field(r, bound, "clientId"))) {
      fail_code(r, state, 2);
    } else if (body.type != ZX_STRING || !plain_text(client) ||
               !integer_limit(timeout, 120000) || !integer_limit(max_bytes, 5242880) ||
               !method_valid(method) ||
               !path_valid(path, !is_reward && zx_mesh_text_is(method, "GET"))) {
      fail_code(r, state, 3);
    } else if (zx_mesh_live_bearer(r, zx_mesh_field(r, bound, "value"), now)) {
      bearer(r, state);
    } else {
      challenge(r, state);
    }
  }
  const char *methods[] = {"poll", "cancel"};
  ZxValue functions[] = {zx_native_closure(r, poll_request, &state, 1),
                         zx_native_closure(r, cancel_request, &state, 1)};
  r->roots = roots.parent;
  return zx_mesh_object(r, methods, functions, 2);
}

ZxValue zx_mesh_start_account_request(ZxRuntime *r, ZxValue options, ZxValue request,
                                      ZxValue host) {
  ZxValue body = zx_mesh_field(r, request, "body");
  if (body.type == ZX_VOID || body.type == ZX_NULL) {
    const char *keys[] = {"method", "path", "body", "timeout", "maxBytes"};
    ZxValue values[] = {zx_mesh_field(r, request, "method"),
                        zx_mesh_field(r, request, "path"), zx_utf8(r, ""),
                        zx_mesh_field(r, request, "timeout"),
                        zx_mesh_field(r, request, "maxBytes")};
    request = zx_mesh_object(r, keys, values, 5);
  }
  return zx_mesh_start_account_operation(r, options, request, host, 0);
}

static ZxValue native_start(ZxRuntime *r, ZxValue self, const ZxValue *args,
                            size_t count) {
  (void)self;
  return count < 3 ? zx_void()
                   : zx_mesh_start_account_request(r, args[0], args[1], args[2]);
}

void zx_mesh_register_account_request(ZxRuntime *r) {
  zx_register_native(r, "mesh.startAccountRequest", native_start);
}
