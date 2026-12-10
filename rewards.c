#include "wire.h"
#include "zx/heap.h"
#include "zx/json.h"

static const char json_type[] = "application/json";

enum { REWARD_TIMEOUT = 15000, REWARD_REPLY_MAX = 1023 };

static ZxValue reward_body(ZxRuntime *r, ZxValue reward) {
  if (!zx_mesh_identifier(reward, 1, 64)) {
    return zx_void();
  }
  const char *keys[] = {"reward"};
  return zx_json_stringify(r, zx_mesh_object(r, keys, &reward, 1));
}

static int contains(const ZxHeap *text, const char *literal) {
  size_t length = strlen(literal);
  if (length > text->length) {
    return 0;
  }
  for (size_t at = 0; at <= text->length - length; at++) {
    if (zx_mesh_match(text->text + at, length, literal)) {
      return 1;
    }
  }
  return 0;
}

static ZxValue parse_claim(ZxRuntime *r, ZxValue value) {
  if (value.type != ZX_STRING || !zx_mesh_json_complete(value.heap)) {
    return zx_void();
  }
  const ZxHeap *json = value.heap;
  double units = zx_mesh_json_unsigned(json, "units");
  double balance = zx_mesh_json_unsigned(json, "balance");
  if (units <= 0 || balance < 0) {
    return zx_void();
  }
  // The released scanner checks these literal bytes anywhere in the document.
  int credited = contains(json, "\"credited\":true");
  if (!credited && !contains(json, "\"credited\":false")) {
    return zx_void();
  }
  const char *keys[] = {"units", "balance", "credited"};
  ZxValue values[] = {zx_number(units), zx_number(balance), zx_boolean(credited)};
  return zx_mesh_object(r, keys, values, 3);
}

static ZxValue native_valid(ZxRuntime *r, ZxValue self, const ZxValue *args,
                            size_t count) {
  (void)r;
  (void)self;
  return zx_boolean(count && zx_mesh_identifier(args[0], 1, 64));
}

static ZxValue native_body(ZxRuntime *r, ZxValue self, const ZxValue *args,
                           size_t count) {
  (void)self;
  return count ? reward_body(r, args[0]) : zx_void();
}

static ZxValue native_parse(ZxRuntime *r, ZxValue self, const ZxValue *args,
                            size_t count) {
  (void)self;
  return count ? parse_claim(r, args[0]) : zx_void();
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

static ZxValue default_number(ZxRuntime *r, ZxValue options, const char *key,
                              int fallback) {
  ZxValue value = zx_mesh_field(r, options, key);
  return value.type == ZX_VOID || value.type == ZX_NULL ? zx_number(fallback) : value;
}

static void put(ZxRuntime *r, ZxValue state, const char *name, ZxValue value) {
  zx_set(r, state, zx_utf8(r, name), value);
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

static ZxValue fail(ZxRuntime *r, ZxValue state, ZxValue code, ZxValue reason) {
  const char *keys[] = {"state", "scope", "code", "transport"};
  ZxValue values[] = {zx_utf8(r, "error"), zx_mesh_field(r, state, "scope"), code,
                      reason};
  return finish(r, state, zx_mesh_object(r, keys, values, 4));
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

static void send(ZxRuntime *r, ZxValue state, ZxValue path, const char *method,
                 ZxValue headers, ZxValue body, ZxValue max_bytes) {
  ZxValue scope = zx_mesh_field(r, state, "scope");
  ZxValue origin = zx_mesh_field(r, scope, "origin");
  const char *keys[] = {"url", "method", "headers", "body", "timeout", "maxBytes"};
  ZxValue values[] = {
      zx_binary(r, 0, origin, path),      zx_utf8(r, method), headers, body,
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
  send(r, state, path, "GET", zx_array(r, &header, 1), zx_utf8(r, ""), zx_number(4095));
}

static void bearer(ZxRuntime *r, ZxValue state) {
  ZxValue body = zx_mesh_field(r, state, "body");
  if (body.type == ZX_VOID) {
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
  send(r, state, zx_utf8(r, "/api/v1/rewards"), "POST", zx_array(r, headers, 5), body,
       zx_mesh_field(r, state, "maxBytes"));
}

static ZxValue challenge_done(ZxRuntime *r, ZxValue state, ZxValue status,
                              ZxValue body) {
  if (status.type != ZX_NUMBER || status.number != 200) {
    return fail_code(r, state,
                     status.type == ZX_NUMBER && status.number == 401 ? 7 : 4);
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
  send(r, state, zx_utf8(r, "/api/v1/sync/login"), "POST",
       zx_mesh_field(r, prepared, "headers"), zx_mesh_field(r, prepared, "body"),
       zx_number(8191));
  return after_send(r, state);
}

static ZxValue login_done(ZxRuntime *r, ZxValue state, ZxValue status, ZxValue body) {
  ZxValue args[] = {status, body, zx_mesh_field(r, state, "now")};
  ZxValue accepted = zx_mesh_accept_login(r, zx_void(), args, 3);
  if (zx_mesh_text_is(zx_mesh_field(r, accepted, "state"), "error")) {
    return fail(r, state, zx_mesh_field(r, accepted, "code"), zx_utf8(r, ""));
  }
  zx_mesh_transport_call(r, state, "writeSession",
                         zx_mesh_field(r, accepted, "session"));
  bearer(r, state);
  return after_send(r, state);
}

static ZxValue poll_reward(ZxRuntime *r, ZxValue self, const ZxValue *args,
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
    const char *keys[] = {"state", "scope", "status", "claim", "body"};
    ZxValue values[] = {zx_utf8(r, "ready"), zx_mesh_field(r, state, "scope"), status,
                        parse_claim(r, body), body};
    return finish(r, state, zx_mesh_object(r, keys, values, 5));
  }
  if (status.type == ZX_NUMBER && status.number == 401) {
    clear_session(r, state);
    if (!zx_truth(zx_mesh_field(r, state, "retried"))) {
      put(r, state, "retried", zx_boolean(1));
      challenge(r, state);
      return after_send(r, state);
    }
    return fail_code(r, state, 7);
  }
  return fail_code(r, state, 6);
}

static ZxValue cancel_reward(ZxRuntime *r, ZxValue self, const ZxValue *args,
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

static ZxValue start_reward(ZxRuntime *r, ZxValue self, const ZxValue *args,
                            size_t count) {
  (void)self;
  if (count < 3) {
    return zx_void();
  }
  ZxValue options = args[0], source = zx_mesh_field(r, options, "identity");
  ZxValue origin = zx_mesh_node_origin(r, zx_mesh_field(r, options, "origin"));
  ZxValue account = zx_mesh_field(r, source, "accountId");
  ZxValue client = zx_mesh_field(r, source, "clientId");
  const char *identity_keys[] = {"accountId", "publicKey", "clientId", "restore"};
  ZxValue identity[] = {account, zx_mesh_field(r, source, "publicKey"), client,
                        zx_mesh_field(r, source, "restore")};
  const char *scope_keys[] = {"origin", "accountId", "clientId"};
  ZxValue scope[] = {origin, account, client};
  ZxValue timeout = default_number(r, options, "timeout", REWARD_TIMEOUT);
  ZxValue max_bytes = default_number(r, options, "maxBytes", REWARD_REPLY_MAX);
  const char *keys[] = {"scope",     "identity", "timeout", "maxBytes",
                        "transport", "id",       "stage"};
  ZxValue values[] = {zx_mesh_object(r, scope_keys, scope, 3),
                      zx_mesh_object(r, identity_keys, identity, 4),
                      timeout,
                      max_bytes,
                      args[2],
                      zx_number(0),
                      zx_utf8(r, "challenge")};
  ZxValue state = zx_mesh_object(r, keys, values, 7);
  ZxRoots roots = {r->roots, &state, 1};
  r->roots = &roots;
  ZxValue now = host_call(r, state, "now");
  put(r, state, "now", now);
  ZxValue body = reward_body(r, args[1]);
  put(r, state, "body", body);
  put(r, state, "sign", host_call(r, state, "readSigner"));
  if (!origin.heap->length || origin.heap->length >= 512) {
    fail_code(r, state, 1);
  } else if (!zx_mesh_hex(account, 64)) {
    fail_code(r, state, 2);
  } else {
    ZxValue bound = host_call(r, state, "readSession");
    if (!zx_lua_raw_equal(origin, zx_mesh_field(r, bound, "origin")) ||
        !zx_lua_raw_equal(account, zx_mesh_field(r, bound, "accountId")) ||
        !zx_lua_raw_equal(client, zx_mesh_field(r, bound, "clientId"))) {
      fail_code(r, state, 2);
    } else if (body.type == ZX_VOID || !plain_text(client) ||
               !integer_limit(timeout, 120000) || !integer_limit(max_bytes, 5242880)) {
      fail_code(r, state, 3);
    } else if (zx_mesh_live_bearer(r, zx_mesh_field(r, bound, "value"), now)) {
      bearer(r, state);
    } else {
      challenge(r, state);
    }
  }
  const char *methods[] = {"poll", "cancel"};
  ZxValue functions[] = {zx_native_closure(r, poll_reward, &state, 1),
                         zx_native_closure(r, cancel_reward, &state, 1)};
  r->roots = roots.parent;
  return zx_mesh_object(r, methods, functions, 2);
}

void zx_mesh_register_rewards(ZxRuntime *r) {
  zx_register_native(r, "mesh.rewardNameValid", native_valid);
  zx_register_native(r, "mesh.buildRewardBody", native_body);
  zx_register_native(r, "mesh.parseRewardClaim", native_parse);
  zx_register_native(r, "mesh.startRewardClaim", start_reward);
}
