#include "wire.h"
#include "zx/heap.h"

static const char friends_path[] = "/api/v1/friends";
static const char requests_path[] = "/api/v1/friends/requests";
static const char json[] = "application/json";
static const char hex[] = "0123456789ABCDEF";

enum { STATS_PATH_MAX = 768, ALIAS_MAX = 64 };

static int space(uint16_t c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static uint16_t lower(uint16_t c) {
  return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}

static int alphanumeric(uint16_t c) {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

static ZxValue normalize_target(ZxRuntime *r, ZxValue target) {
  if (target.type != ZX_STRING) {
    return zx_void();
  }
  const uint16_t *text = target.heap->text;
  size_t start = 0, end = target.heap->length;
  while (start < end && space(text[start])) {
    start++;
  }
  if (start < end && text[start] == '@') {
    start++;
  }
  while (end > start && space(text[end - 1])) {
    end--;
  }
  size_t length = end - start;
  uint16_t normalized[64];
  if (length == 64 && zx_hex_valid(text + start, length)) {
    for (size_t i = 0; i < length; i++) {
      normalized[i] = lower(text[start + i]);
    }
    return zx_string(r, normalized, length);
  }
  if (!length || length > 32) {
    return zx_void();
  }
  normalized[0] = '@';
  for (size_t i = 0; i < length; i++) {
    uint16_t c = text[start + i];
    if (!alphanumeric(c) && c != '_') {
      return zx_void();
    }
    normalized[i + 1] = lower(c);
  }
  return zx_string(r, normalized, length + 1);
}

static ZxValue surround(ZxRuntime *r, const char *prefix, ZxValue text,
                        const char *suffix) {
  return zx_binary(r, 0, zx_binary(r, 0, zx_utf8(r, prefix), text), zx_utf8(r, suffix));
}

static ZxValue friend_request_body(ZxRuntime *r, ZxValue target) {
  ZxValue normalized = normalize_target(r, target);
  return normalized.type == ZX_VOID ? normalized
                                    : surround(r, "{\"target\":\"", normalized, "\"}");
}

static int append_query(char *path, size_t *used, const char *prefix, ZxValue value) {
  size_t prefix_size = strlen(prefix);
  if (value.type != ZX_STRING || !value.heap->length ||
      prefix_size + value.heap->length >= STATS_PATH_MAX - *used) {
    return 0;
  }
  memcpy(path + *used, prefix, prefix_size);
  *used += prefix_size;
  char bytes[STATS_PATH_MAX * 3 + 1];
  size_t size = zx_encode_utf8(value.heap, bytes);
  for (size_t i = 0; i < size; i++) {
    uint8_t byte = (uint8_t)bytes[i];
    int plain =
        alphanumeric(byte) || byte == '_' || byte == '-' || byte == '.' || byte == ':';
    if (*used + (plain ? 1 : 3) >= STATS_PATH_MAX) {
      return 0;
    }
    if (plain) {
      path[(*used)++] = (char)byte;
    } else {
      path[(*used)++] = '%';
      path[(*used)++] = hex[byte >> 4];
      path[(*used)++] = hex[byte & 15];
    }
  }
  return 1;
}

static ZxValue stats_path(ZxRuntime *r, ZxValue app, ZxValue practice, ZxValue metric) {
  char path[STATS_PATH_MAX];
  size_t used = 0;
  if (!append_query(path, &used, "/api/v1/friends/stats?app=", app) ||
      !append_query(path, &used, "&practice=", practice) ||
      !append_query(path, &used, "&metric=", metric)) {
    return zx_void();
  }
  return zx_utf8_bytes(r, path, used);
}

static ZxValue friend_action_path(ZxRuntime *r, ZxValue id, ZxValue action) {
  if (id.type != ZX_STRING || !id.heap->length || id.heap->length > 128 ||
      !(zx_mesh_text_is(action, "accept") || zx_mesh_text_is(action, "decline"))) {
    return zx_void();
  }
  for (size_t i = 0; i < id.heap->length; i++) {
    uint16_t c = id.heap->text[i];
    if (!alphanumeric(c) && c != '-' && c != '_') {
      return zx_void();
    }
  }
  ZxValue path = surround(r, "/api/v1/friends/requests/", id, "/");
  return zx_binary(r, 0, path, action);
}

static ZxValue friend_path(ZxRuntime *r, ZxValue id) {
  return zx_mesh_hex(id, 64) ? zx_binary(r, 0, zx_utf8(r, "/api/v1/friends/"), id)
                             : zx_void();
}

static ZxValue alias_body(ZxRuntime *r, ZxValue account, ZxValue alias) {
  if (!zx_mesh_hex(account, 64) || alias.type != ZX_STRING || !alias.heap->length ||
      alias.heap->length > ALIAS_MAX) {
    return zx_void();
  }
  char bytes[ALIAS_MAX * 3 + 1];
  if (zx_encode_utf8(alias.heap, bytes) > ALIAS_MAX) {
    return zx_void();
  }
  // This wire format keeps original UTF-16 units and uppercase control escapes.
  uint16_t escaped[ALIAS_MAX * 6];
  size_t used = 0;
  const char *short_escape = "btnvfr";
  for (size_t i = 0; i < alias.heap->length; i++) {
    uint16_t c = alias.heap->text[i];
    if (c == '"' || c == '\\') {
      escaped[used++] = '\\';
      escaped[used++] = c;
    } else if (c >= '\b' && c <= '\r' && c != '\v') {
      escaped[used++] = '\\';
      escaped[used++] = (uint16_t)short_escape[c - '\b'];
    } else if (c < ' ') {
      escaped[used++] = '\\';
      escaped[used++] = 'u';
      escaped[used++] = '0';
      escaped[used++] = '0';
      escaped[used++] = (uint16_t)hex[c >> 4];
      escaped[used++] = (uint16_t)hex[c & 15];
    } else {
      escaped[used++] = c;
    }
  }
  ZxValue prefix = surround(r, "{\"user_id_hash\":\"", account, "\",\"alias\":\"");
  ZxValue body = zx_binary(r, 0, prefix, zx_string(r, escaped, used));
  return zx_binary(r, 0, body, zx_utf8(r, "\"}"));
}

static ZxValue native_target(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return n ? normalize_target(r, a[0]) : zx_void();
}

static ZxValue native_request_body(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                   size_t n) {
  (void)self;
  return n ? friend_request_body(r, a[0]) : zx_void();
}

static ZxValue native_stats_path(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                 size_t n) {
  (void)self;
  return n >= 3 ? stats_path(r, a[0], a[1], a[2]) : zx_void();
}

static ZxValue native_action_path(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                  size_t n) {
  (void)self;
  return n >= 2 ? friend_action_path(r, a[0], a[1]) : zx_void();
}

static ZxValue native_friend_path(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                  size_t n) {
  (void)self;
  return n ? friend_path(r, a[0]) : zx_void();
}

static ZxValue native_alias_body(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                 size_t n) {
  (void)self;
  return n >= 2 ? alias_body(r, a[0], a[1]) : zx_void();
}

static ZxValue build_wire(ZxRuntime *r, ZxValue request, ZxValue app, ZxValue account) {
  ZxValue kind = zx_mesh_field(r, request, "kind");
  ZxValue path, body = zx_utf8(r, "");
  const char *method = "GET";
  if (zx_mesh_text_is(kind, "send-friend-request")) {
    path = zx_utf8(r, requests_path);
    method = "POST";
    body = friend_request_body(r, zx_mesh_field(r, request, "target"));
  } else if (zx_mesh_text_is(kind, "friend-action")) {
    path = friend_action_path(r, zx_mesh_field(r, request, "requestId"),
                              zx_mesh_field(r, request, "action"));
    method = "POST";
    body = zx_utf8(r, "{}");
  } else if (zx_mesh_text_is(kind, "remove-friend")) {
    path = friend_path(r, zx_mesh_field(r, request, "friendId"));
    method = "DELETE";
  } else if (zx_mesh_text_is(kind, "friend-requests")) {
    path = zx_utf8(r, requests_path);
  } else if (zx_mesh_text_is(kind, "friends")) {
    path = zx_utf8(r, friends_path);
  } else if (zx_mesh_text_is(kind, "friend-stats")) {
    path = stats_path(r, app, zx_mesh_field(r, request, "practice"),
                      zx_mesh_field(r, request, "metric"));
  } else {
    path = zx_utf8(r, "/api/v1/account/alias");
    method = "POST";
    body = alias_body(r, account, zx_mesh_field(r, request, "alias"));
  }
  if (path.type == ZX_VOID || body.type == ZX_VOID) {
    return zx_void();
  }
  const char *keys[] = {"method", "path", "body"};
  ZxValue values[] = {zx_utf8(r, method), path, body};
  return zx_mesh_object(r, keys, values, 3);
}

static int integer(ZxValue value, int max) {
  return value.type == ZX_NUMBER && value.number >= 1 && value.number <= max &&
         floor(value.number) == value.number;
}

static int plain_text(ZxValue value) {
  if (value.type != ZX_STRING || !value.heap->length) {
    return 0;
  }
  for (size_t i = 0; i < value.heap->length; i++) {
    uint16_t c = value.heap->text[i];
    if (c < 33 || c > 126 || c == '"' || c == '\\') {
      return 0;
    }
  }
  return 1;
}

static void set(ZxRuntime *r, ZxValue state, const char *key, ZxValue value) {
  zx_set(r, state, zx_utf8(r, key), value);
}

static ZxValue finish(ZxRuntime *r, ZxValue state, ZxValue result) {
  set(r, state, "sign", zx_void());
  set(r, state, "final", result);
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

static ZxValue pending(ZxRuntime *r, ZxValue state) {
  const char *keys[] = {"state", "stage"};
  ZxValue values[] = {zx_utf8(r, "pending"), zx_mesh_field(r, state, "stage")};
  return zx_mesh_object(r, keys, values, 2);
}

static ZxValue after_send(ZxRuntime *r, ZxValue state) {
  ZxValue final = zx_mesh_field(r, state, "final");
  return final.type == ZX_VOID ? pending(r, state) : final;
}

static ZxValue transport_failure(ZxRuntime *r, ZxValue state, ZxValue reply) {
  ZxValue stage = zx_mesh_field(r, state, "stage");
  ZxValue reason = zx_mesh_text_is(zx_mesh_field(r, reply, "state"), "error")
                       ? zx_mesh_field(r, reply, "error")
                       : zx_utf8(r, "protocol");
  return fail(r, state, zx_number(zx_mesh_text_is(stage, "challenge") ? 4 : 6), reason);
}

static void send(ZxRuntime *r, ZxValue state, ZxValue path, ZxValue method,
                 ZxValue headers, ZxValue body, ZxValue max_bytes) {
  ZxValue origin = zx_mesh_field(r, zx_mesh_field(r, state, "scope"), "origin");
  const char *keys[] = {"url", "method", "headers", "body", "timeout", "maxBytes"};
  ZxValue values[] = {zx_binary(r, 0, origin, path),      method,   headers, body,
                      zx_mesh_field(r, state, "timeout"), max_bytes};
  ZxValue request = zx_mesh_object(r, keys, values, 6);
  ZxValue reply = zx_mesh_transport_call(r, state, "start", request);
  ZxValue id = zx_mesh_field(r, reply, "id");
  if (zx_mesh_text_is(zx_mesh_field(r, reply, "state"), "started") &&
      integer(id, 2147483647)) {
    set(r, state, "id", id);
  } else {
    transport_failure(r, state, reply);
  }
}

static void write_session(ZxRuntime *r, ZxValue state, ZxValue session) {
  ZxRoots roots = {r->roots, &session, 1};
  r->roots = &roots;
  zx_call(r, zx_mesh_field(r, state, "writeSession"), &session, 1);
  r->roots = roots.parent;
}

static void clear_session(ZxRuntime *r, ZxValue state) {
  ZxValue empty = zx_utf8(r, ""), zero = zx_number(0), no = zx_boolean(0);
  const char *keys[] = {"token",      "alias",        "aliasKnown",
                        "picture",    "pictureKnown", "expiresIn",
                        "serverTime", "loginTime",    "expiresAt"};
  ZxValue values[] = {empty, empty, no, zero, no, zero, zero, zero, zero};
  write_session(r, state, zx_mesh_object(r, keys, values, 9));
}

static void challenge(ZxRuntime *r, ZxValue state) {
  clear_session(r, state);
  ZxValue account = zx_mesh_field(r, zx_mesh_field(r, state, "scope"), "accountId");
  ZxValue path = zx_mesh_challenge_path(r, account);
  set(r, state, "stage", zx_utf8(r, "challenge"));
  ZxValue accept = zx_mesh_header(r, "Accept", zx_utf8(r, json));
  send(r, state, path, zx_utf8(r, "GET"), zx_array(r, &accept, 1), zx_utf8(r, ""),
       zx_number(4095));
}

static void bearer(ZxRuntime *r, ZxValue state) {
  set(r, state, "stage", zx_utf8(r, "bearer"));
  ZxValue bound = zx_call(r, zx_mesh_field(r, state, "readSession"), NULL, 0);
  ZxValue token = zx_mesh_field(r, zx_mesh_field(r, bound, "value"), "token");
  ZxValue scope = zx_mesh_field(r, state, "scope");
  ZxValue wire = zx_mesh_field(r, state, "wire"), body = zx_mesh_field(r, wire, "body");
  ZxValue json_value = zx_utf8(r, json);
  ZxValue headers[] = {
      zx_mesh_header(r, "X-Mesh-User", zx_mesh_field(r, scope, "accountId")),
      zx_mesh_header(r, "X-Mesh-Client", zx_mesh_field(r, scope, "clientId")),
      zx_mesh_header(r, "Authorization", zx_binary(r, 0, zx_utf8(r, "Bearer "), token)),
      zx_mesh_header(r, "Accept", json_value),
      zx_mesh_header(r, "Content-Type", json_value)};
  send(r, state, zx_mesh_field(r, wire, "path"), zx_mesh_field(r, wire, "method"),
       zx_array(r, headers, body.heap->length ? 5 : 4), body,
       zx_mesh_field(r, state, "maxBytes"));
}

static ZxValue challenge_done(ZxRuntime *r, ZxValue state, double status,
                              ZxValue body) {
  if (status != 200) {
    return fail_code(r, state, status == 401 ? 7 : 4);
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
  set(r, state, "sign", zx_void());
  if (!zx_truth(zx_mesh_field(r, prepared, "ok"))) {
    return fail(r, state, zx_mesh_field(r, prepared, "code"), zx_utf8(r, ""));
  }
  set(r, state, "stage", zx_utf8(r, "login"));
  send(r, state, zx_utf8(r, "/api/v1/sync/login"), zx_utf8(r, "POST"),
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
  write_session(r, state, zx_mesh_field(r, accepted, "session"));
  bearer(r, state);
  return after_send(r, state);
}

static ZxValue poll_social(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)a;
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
    return pending(r, state);
  }
  set(r, state, "id", zx_number(0));
  if (!zx_mesh_text_is(phase, "done")) {
    return transport_failure(r, state, reply);
  }
  ZxValue stage = zx_mesh_field(r, state, "stage");
  ZxValue status = zx_mesh_field(r, reply, "status"),
          body = zx_mesh_field(r, reply, "body");
  double code = status.type == ZX_NUMBER ? status.number : NAN;
  if (zx_mesh_text_is(stage, "challenge")) {
    return challenge_done(r, state, code, body);
  }
  if (zx_mesh_text_is(stage, "login")) {
    return login_done(r, state, status, body);
  }
  if (code >= 200 && code < 300) {
    const char *keys[] = {"state", "scope", "status", "body"};
    ZxValue values[] = {zx_utf8(r, "ready"), zx_mesh_field(r, state, "scope"), status,
                        body};
    return finish(r, state, zx_mesh_object(r, keys, values, 4));
  }
  if (code == 401) {
    clear_session(r, state);
    if (!zx_truth(zx_mesh_field(r, state, "retried"))) {
      set(r, state, "retried", zx_boolean(1));
      challenge(r, state);
      return after_send(r, state);
    }
    return fail_code(r, state, 7);
  }
  return fail_code(r, state, 6);
}

static ZxValue cancel_social(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)a;
  (void)n;
  ZxValue state = self.heap->items[0];
  ZxValue final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue id = zx_mesh_field(r, state, "id");
  set(r, state, "id", zx_number(0));
  const char *keys[] = {"state", "scope", "code"};
  ZxValue values[] = {zx_utf8(r, "cancelled"), zx_mesh_field(r, state, "scope"),
                      zx_number(6)};
  ZxValue result = finish(r, state, zx_mesh_object(r, keys, values, 3));
  if (zx_truth(id)) {
    zx_mesh_transport_call(r, state, "cancel", id);
  }
  return result;
}

static ZxValue default_number(ZxRuntime *r, ZxValue options, const char *key,
                              int fallback) {
  ZxValue value = zx_mesh_field(r, options, key);
  return value.type == ZX_VOID || value.type == ZX_NULL ? zx_number(fallback) : value;
}

static int same(ZxRuntime *r, ZxValue bound, const char *key, ZxValue value) {
  return zx_truth(zx_binary(r, 6, zx_mesh_field(r, bound, key), value));
}

static ZxValue start_social(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  if (n < 3) {
    return zx_void();
  }
  ZxValue options = a[0], source = zx_mesh_field(r, options, "identity");
  ZxValue origin = zx_mesh_node_origin(r, zx_mesh_field(r, options, "origin"));
  ZxValue account = zx_mesh_field(r, source, "accountId");
  ZxValue client = zx_mesh_field(r, source, "clientId");
  const char *identity_keys[] = {"accountId", "publicKey", "clientId", "restore"};
  ZxValue identity[] = {account, zx_mesh_field(r, source, "publicKey"), client,
                        zx_mesh_field(r, source, "restore")};
  const char *scope_keys[] = {"origin", "accountId", "clientId"};
  ZxValue scope[] = {origin, account, client};
  const char *keys[] = {"scope",       "identity",     "timeout",   "maxBytes",
                        "readSession", "writeSession", "transport", "id"};
  ZxValue values[] = {zx_mesh_object(r, scope_keys, scope, 3),
                      zx_mesh_object(r, identity_keys, identity, 4),
                      default_number(r, options, "timeout", 15000),
                      default_number(r, options, "maxBytes", 4095),
                      zx_mesh_field(r, a[2], "readSession"),
                      zx_mesh_field(r, a[2], "writeSession"),
                      a[2],
                      zx_number(0)};
  ZxValue state = zx_mesh_object(r, keys, values, 8);
  ZxRoots roots = {r->roots, &state, 1};
  r->roots = &roots;
  ZxValue now = zx_call(r, zx_mesh_field(r, a[2], "now"), NULL, 0);
  set(r, state, "now", now);
  set(r, state, "sign", zx_mesh_field(r, options, "sign"));
  ZxValue wire = build_wire(r, a[1], zx_mesh_field(r, options, "appId"), account);
  set(r, state, "wire", wire);
  if (origin.type != ZX_STRING || !origin.heap->length || origin.heap->length >= 512) {
    fail_code(r, state, 1);
  } else if (!zx_mesh_hex(account, 64)) {
    fail_code(r, state, 2);
  } else {
    ZxValue bound = zx_call(r, zx_mesh_field(r, state, "readSession"), NULL, 0);
    ZxValue session = zx_mesh_field(r, bound, "value");
    ZxValue token = zx_mesh_field(r, session, "token");
    ZxValue expires = zx_mesh_field(r, session, "expiresAt");
    if (!same(r, bound, "origin", origin) || !same(r, bound, "accountId", account) ||
        !same(r, bound, "clientId", client)) {
      fail_code(r, state, 2);
    } else if (wire.type == ZX_VOID || !plain_text(client) ||
               !integer(values[2], 120000) || !integer(values[3], 5242880)) {
      fail_code(r, state, 3);
    } else if (token.type == ZX_STRING && token.heap->length &&
               expires.type == ZX_NUMBER && now.type == ZX_NUMBER &&
               expires.number > now.number) {
      bearer(r, state);
    } else {
      challenge(r, state);
    }
  }
  const char *methods[] = {"poll", "cancel"};
  ZxValue closures[] = {zx_native_closure(r, poll_social, &state, 1),
                        zx_native_closure(r, cancel_social, &state, 1)};
  r->roots = roots.parent;
  return zx_mesh_object(r, methods, closures, 2);
}

void zx_mesh_register_social(ZxRuntime *r) {
  zx_register_native(r, "mesh.normalizeFriendTarget", native_target);
  zx_register_native(r, "mesh.buildFriendRequestBody", native_request_body);
  zx_register_native(r, "mesh.buildFriendStatsPath", native_stats_path);
  zx_register_native(r, "mesh.buildFriendActionPath", native_action_path);
  zx_register_native(r, "mesh.buildFriendPath", native_friend_path);
  zx_register_native(r, "mesh.buildAliasBody", native_alias_body);
  zx_register_native(r, "mesh.startSocial", start_social);
}
