#include "wire.h"
#include "zx/heap.h"
#include "json-wire.h"

enum {
  TRANSACTION_MESSAGE_MAX = 4096,
  TRANSACTION_HEADER_MAX = 8192,
  SYNC_REPLY_MAX = 5242880,
  URL_MAX = 2047,
  REQUEST_TIMEOUT = 30000,
  REGISTRATION_WINDOW = 3600,
  TRANSACTION_EXPIRY = 300,
  SERVER_CLOCK_WINDOW = 86400
};

static const char registration_path[] = "/api/v1/account/devices";
static const char sync_path[] = "/api/v1/sync";
static const char json[] = "application/json";
static const double integer_max = 9007199254740991.0;

static ZxValue field(ZxRuntime *r, ZxValue obj, const char *name) {
  return zx_mesh_field(r, obj, name);
}

static void put(ZxRuntime *r, ZxValue obj, const char *name, ZxValue value) {
  zx_set(r, obj, zx_utf8(r, name), value);
}

static int equal(ZxRuntime *r, ZxValue a, ZxValue b) {
  return zx_truth(zx_binary(r, 6, a, b));
}

static int integer_between(ZxValue value, double low, double high) {
  return value.type == ZX_NUMBER && value.number >= low && value.number <= high &&
         floor(value.number) == value.number;
}

static int plain(ZxValue value) {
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

static ZxValue finish(ZxRuntime *r, ZxValue state, ZxValue result) {
  put(r, state, "sign", zx_void());
  put(r, state, "signDevice", zx_void());
  put(r, state, "final", result);
  return result;
}

static ZxValue fail(ZxRuntime *r, ZxValue state, int code, ZxValue transport) {
  const char *keys[] = {"state", "code", "transport"};
  ZxValue values[] = {zx_utf8(r, "error"), zx_number(code), transport};
  return finish(r, state, zx_mesh_object(r, keys, values, 3));
}

static ZxValue fail_code(ZxRuntime *r, ZxValue state, int code) {
  return fail(r, state, code, zx_utf8(r, ""));
}

static ZxValue transport_failure(ZxRuntime *r, ZxValue state, ZxValue reply) {
  ZxValue reason = zx_mesh_text_is(field(r, reply, "state"), "error")
                       ? field(r, reply, "error")
                       : zx_utf8(r, "protocol");
  return fail(r, state, 6, reason);
}

static ZxValue clock_now(ZxRuntime *r, ZxValue state) {
  return zx_call(r, field(r, state, "now"), NULL, 0);
}

static double server_now(ZxRuntime *r, ZxValue session, double at) {
  double server = field(r, session, "serverTime").number;
  double login = field(r, session, "loginTime").number;
  return server <= 0 || login <= 0 || at < login || at - login > SERVER_CLOCK_WINDOW
             ? at
             : server + at - login;
}

static ZxValue nonce(ZxRuntime *r, ZxValue state) {
  ZxValue value = zx_call(r, field(r, state, "random"), NULL, 0);
  return zx_mesh_hex(value, 64) ? value : zx_void();
}

static ZxValue signature(ZxRuntime *r, ZxValue signer, ZxValue message, size_t length) {
  if (signer.type == ZX_VOID) {
    return signer;
  }
  ZxValue value = zx_call(r, signer, &message, 1);
  return zx_mesh_hex(value, length) ? value : zx_void();
}

static void registration_fields(ZxRuntime *r, ZxValue state, ZxValue values[6]) {
  values[0] = field(r, state, "origin");
  values[1] = field(r, state, "account");
  values[2] = field(r, state, "app");
  values[3] = field(r, state, "client");
  values[4] = field(r, state, "device");
  values[5] = field(r, state, "devicePublic");
}

static const char *const registration_keys[] = {
    "server", "account", "app", "client", "device", "publicKey", "expiresAt"};

static int current_registration(ZxRuntime *r, ZxValue state, ZxValue hint, double at) {
  if (hint.type == ZX_VOID || hint.type == ZX_NULL) {
    return 0;
  }
  double expires = field(r, hint, "expiresAt").number;
  if (at < 0 || expires <= at || expires - at > REGISTRATION_WINDOW) {
    return 0;
  }
  ZxValue values[6];
  registration_fields(r, state, values);
  for (size_t i = 0; i < sizeof values / sizeof *values; i++) {
    if (!equal(r, values[i], field(r, hint, registration_keys[i]))) {
      return 0;
    }
  }
  return 1;
}

static ZxValue remember(ZxRuntime *r, ZxValue state, ZxValue at) {
  if (at.number < 0 || at.number > integer_max - REGISTRATION_WINDOW) {
    return zx_null();
  }
  ZxValue values[7];
  registration_fields(r, state, values);
  values[6] = zx_number(at.number + REGISTRATION_WINDOW);
  return zx_mesh_object(r, registration_keys, values, 7);
}

static ZxValue request_headers(ZxRuntime *r, ZxValue state, ZxValue tx) {
  ZxValue headers[6];
  size_t n = 0;
  headers[n++] = zx_mesh_header(r, "X-Mesh-User", field(r, state, "account"));
  headers[n++] = zx_mesh_header(r, "X-Mesh-Client", field(r, state, "client"));
  if (tx.type != ZX_VOID) {
    headers[n++] = zx_mesh_header(r, "X-Mesh-Tx", tx);
  }
  ZxValue token = field(r, field(r, state, "session"), "token");
  headers[n++] =
      zx_mesh_header(r, "Authorization", zx_binary(r, 0, zx_utf8(r, "Bearer "), token));
  headers[n++] = zx_mesh_header(r, "Accept", zx_utf8(r, json));
  headers[n++] = zx_mesh_header(r, "Content-Type", zx_utf8(r, json));
  return zx_array(r, headers, n);
}

static void send(ZxRuntime *r, ZxValue state, const char *stage, const char *path,
                 ZxValue body, ZxValue tx, ZxValue limit) {
  ZxValue url = zx_binary(r, 0, field(r, state, "origin"), zx_utf8(r, path));
  if (url.heap->length > URL_MAX) {
    fail_code(r, state, 1);
    return;
  }
  put(r, state, "stage", zx_utf8(r, stage));
  const char *keys[] = {"url", "method", "headers", "body", "timeout", "maxBytes"};
  ZxValue values[] = {url,  zx_utf8(r, "POST"),         request_headers(r, state, tx),
                      body, zx_number(REQUEST_TIMEOUT), limit};
  ZxValue reply =
      zx_mesh_transport_call(r, state, "start", zx_mesh_object(r, keys, values, 6));
  ZxValue id = field(r, reply, "id");
  if (zx_mesh_text_is(field(r, reply, "state"), "started") &&
      integer_between(id, 1, 2147483647.0)) {
    put(r, state, "id", id);
  } else {
    transport_failure(r, state, reply);
  }
}

static ZxValue transcript(ZxRuntime *r, const char *prefix, const ZxValue *lines,
                          size_t count, size_t limit) {
  char text[TRANSACTION_MESSAGE_MAX];
  if (limit > sizeof text) {
    return zx_void();
  }
  size_t used = strlen(prefix);
  memcpy(text, prefix, used);
  for (size_t i = 0; i < count; i++) {
    ZxHeap *line = lines[i].heap;
    if (line->length >= limit - used - 1) {
      return zx_void();
    }
    for (size_t j = 0; j < line->length; j++) {
      text[used++] = (char)line->text[j];
    }
    text[used++] = '\n';
  }
  return zx_utf8_bytes(r, text, used);
}

static ZxValue signed_json(ZxRuntime *r, const char *const *keys, ZxValue *values,
                           size_t count, size_t expiry_index) {
  double expiry = values[expiry_index].number;
  if (isfinite(expiry)) {
    return zx_mesh_json_write(r, zx_mesh_object(r, keys, values, count));
  }
  // The released transcript interpolates the expiry directly. Preserve its
  // literal spelling even for a caller-supplied non-finite server time.
  ZxValue before = zx_mesh_json_write(r, zx_mesh_object(r, keys, values, expiry_index));
  ZxValue after = zx_mesh_json_write(r, zx_mesh_object(r, keys + expiry_index + 1,
                                                       values + expiry_index + 1,
                                                       count - expiry_index - 1));
  ZxValue text = zx_string(r, before.heap->text, before.heap->length - 1);
  text = zx_binary(r, 0, text, zx_utf8(r, ",\"expires_at\":"));
  text = zx_binary(r, 0, text, zx_text(r, values[expiry_index]));
  text = zx_binary(r, 0, text, zx_utf8(r, ","));
  return zx_binary(r, 0, text,
                   zx_string(r, after.heap->text + 1, after.heap->length - 1));
}

static void send_registration(ZxRuntime *r, ZxValue state) {
  ZxValue at = clock_now(r, state), session = field(r, state, "session");
  if (!zx_mesh_session_valid(r, session, at)) {
    fail_code(r, state, 7);
    return;
  }
  ZxValue iv = nonce(r, state);
  double time = server_now(r, session, at.number);
  if (iv.type == ZX_VOID || time <= 0 || time > integer_max - TRANSACTION_EXPIRY) {
    fail_code(r, state, 5);
    return;
  }
  ZxValue expires = zx_number(time + TRANSACTION_EXPIRY);
  ZxValue account = field(r, state, "account"), app = field(r, state, "app"),
          device = field(r, state, "device"), client = field(r, state, "client"),
          public_key = field(r, state, "devicePublic");
  ZxValue lines[] = {account, app, device, client, public_key, iv, zx_text(r, expires)};
  ZxValue message = transcript(r, "mesh-device-registration-v1\n", lines, 7,
                               MESH_REGISTRATION_MESSAGE_MAX);
  if (message.type == ZX_VOID) {
    fail_code(r, state, 3);
    return;
  }
  ZxRoots root = {r->roots, &iv, 1};
  r->roots = &root;
  ZxValue signed_message = signature(r, field(r, state, "sign"), message, 4840);
  r->roots = root.parent;
  if (signed_message.type == ZX_VOID) {
    fail_code(r, state, 5);
    return;
  }
  const char *keys[] = {"app_id", "device_key_id", "client_id", "public_key",
                        "nonce",  "expires_at",    "signature"};
  ZxValue values[] = {app, device, client, public_key, iv, expires, signed_message};
  ZxValue body = signed_json(r, keys, values, 7, 5);
  if (!zx_mesh_utf8_under(r, body, MESH_REGISTRATION_BODY_MAX)) {
    fail_code(r, state, 3);
    return;
  }
  send(r, state, "registration", registration_path, body, zx_void(),
       zx_number(MESH_REGISTRATION_REPLY_MAX));
}

static void send_sync(ZxRuntime *r, ZxValue state) {
  ZxValue at = clock_now(r, state), session = field(r, state, "session");
  if (!zx_mesh_session_valid(r, session, at)) {
    fail_code(r, state, 7);
    return;
  }
  // Keep the earlier nonce and both signatures alive across caller callbacks.
  ZxValue held[5] = {0};
  ZxRoots root = {r->roots, held, sizeof held / sizeof *held};
  r->roots = &root;
  ZxValue tx = held[0] = nonce(r, state);
  ZxValue iv = tx.type == ZX_VOID ? zx_void() : (held[1] = nonce(r, state));
  double time = server_now(r, session, at.number);
  if (iv.type == ZX_VOID || time <= 0 || time > integer_max - TRANSACTION_EXPIRY) {
    fail_code(r, state, 5);
    goto done;
  }
  ZxValue body = field(r, state, "body"),
          expires = zx_number(time + TRANSACTION_EXPIRY);
  ZxValue sha256 = zx_native(r, zx_utf8(r, "crypto.sha256"));
  ZxValue hash = held[2] = zx_call(r, sha256, &body, 1);
  ZxValue account = field(r, state, "account"), app = field(r, state, "app"),
          device = field(r, state, "device");
  ZxValue lines[] = {tx,
                     account,
                     app,
                     device,
                     zx_utf8(r, "POST"),
                     zx_utf8(r, sync_path),
                     hash,
                     iv,
                     zx_text(r, expires)};
  ZxValue message = held[3] =
      transcript(r, "mesh-tx-v1\n6\n", lines, 9, TRANSACTION_MESSAGE_MAX);
  if (message.type == ZX_VOID) {
    fail_code(r, state, 3);
    goto done;
  }
  ZxValue signed_message = held[4] =
      signature(r, field(r, state, "sign"), message, 4840);
  ZxValue signed_device = signed_message.type == ZX_VOID
                              ? zx_void()
                              : signature(r, field(r, state, "signDevice"), message,
                                          MESH_MLDSA_SIGNATURE_HEX);
  if (signed_device.type == ZX_VOID) {
    fail_code(r, state, 5);
    goto done;
  }
  const char *keys[] = {"protocol_version",
                        "tx_id",
                        "account_id",
                        "app_id",
                        "device_key_id",
                        "method",
                        "path",
                        "body_sha256",
                        "nonce",
                        "expires_at",
                        "signature_context",
                        "signature",
                        "device_signature"};
  ZxValue values[] = {zx_number(6),
                      tx,
                      account,
                      app,
                      device,
                      zx_utf8(r, "POST"),
                      zx_utf8(r, sync_path),
                      hash,
                      iv,
                      expires,
                      zx_utf8(r, "mesh-tx-v1"),
                      zx_mesh_signature_field(r, signed_message),
                      zx_mesh_signature_field(r, signed_device)};
  ZxValue header = signed_json(r, keys, values, 13, 9);
  if (!zx_mesh_utf8_under(r, header, TRANSACTION_HEADER_MAX)) {
    fail_code(r, state, 3);
    goto done;
  }
  send(r, state, "sync", sync_path, body, header, field(r, state, "maxBytes"));
done:
  r->roots = root.parent;
}

static ZxValue pending(ZxRuntime *r, ZxValue state, const char *stage) {
  ZxValue final = field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  const char *keys[] = {"state", "stage"};
  ZxValue values[] = {zx_utf8(r, "pending"),
                      stage ? zx_utf8(r, stage) : field(r, state, "stage")};
  return zx_mesh_object(r, keys, values, 2);
}

static ZxValue ready(ZxRuntime *r, ZxValue state, ZxValue status, ZxValue body) {
  put(r, state, "sign", zx_void());
  put(r, state, "signDevice", zx_void());
  ZxRoots root = {r->roots, &body, 1};
  r->roots = &root;
  ZxValue at = clock_now(r, state);
  r->roots = root.parent;
  const char *scope_keys[] = {"origin", "accountId", "appId"};
  ZxValue scope_values[] = {field(r, state, "origin"), field(r, state, "account"),
                            field(r, state, "app")};
  const char *keys[] = {"state", "scope", "status", "body", "registration"};
  ZxValue values[] = {zx_utf8(r, "ready"),
                      zx_mesh_object(r, scope_keys, scope_values, 3), status, body,
                      remember(r, state, at)};
  return finish(r, state, zx_mesh_object(r, keys, values, 5));
}

static int reply_error(ZxRuntime *r, ZxValue body, const char *reason) {
  return zx_mesh_text_is(field(r, zx_mesh_decode_object(r, body), "error"), reason);
}

static ZxValue poll_records(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)args;
  (void)n;
  ZxValue state = self.heap->items[0], final = field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue reply = zx_mesh_transport_call(r, state, "poll", field(r, state, "id"));
  ZxValue phase = field(r, reply, "state");
  if (zx_mesh_text_is(phase, "pending")) {
    const char *keys[] = {"state", "stage"};
    ZxValue values[] = {zx_utf8(r, "pending"), field(r, state, "stage")};
    return zx_mesh_object(r, keys, values, 2);
  }
  put(r, state, "id", zx_number(0));
  if (!zx_mesh_text_is(phase, "done")) {
    return transport_failure(r, state, reply);
  }
  ZxValue status = field(r, reply, "status"), body = field(r, reply, "body");
  if (zx_mesh_text_is(field(r, state, "stage"), "registration")) {
    if (status.number < 200 || status.number >= 300) {
      return fail_code(r, state, status.number == 401 ? 7 : 6);
    }
    // The registration path sampled the clock before the next send's gate.
    clock_now(r, state);
    send_sync(r, state);
    return pending(r, state, "sync");
  }
  if (status.number >= 200 && status.number < 300) {
    return ready(r, state, status, body);
  }
  double replays = field(r, state, "replays").number;
  if (status.number == 409 && replays < 2 &&
      reply_error(r, body, "signed transaction replay")) {
    put(r, state, "replays", zx_number(replays + 1));
    send_sync(r, state);
    return pending(r, state, "sync");
  }
  if (status.number == 401 && zx_truth(field(r, state, "cached")) &&
      !zx_truth(field(r, state, "retried")) &&
      reply_error(r, body, "device key not registered")) {
    put(r, state, "retried", zx_boolean(1));
    send_registration(r, state);
    return pending(r, state, "registration");
  }
  if (status.number == 408 || status.number == 429 || status.number >= 500) {
    return fail(r, state, 6, zx_utf8(r, "transient"));
  }
  return fail_code(r, state, status.number == 401 ? 7 : 6);
}

static ZxValue cancel_records(ZxRuntime *r, ZxValue self, const ZxValue *args,
                              size_t n) {
  (void)args;
  (void)n;
  ZxValue state = self.heap->items[0], final = field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue id = field(r, state, "id");
  if (zx_truth(id)) {
    zx_mesh_transport_call(r, state, "cancel", id);
  }
  put(r, state, "id", zx_number(0));
  const char *keys[] = {"state"};
  ZxValue values[] = {zx_utf8(r, "cancelled")};
  return finish(r, state, zx_mesh_object(r, keys, values, 1));
}

static ZxValue snapshot(ZxRuntime *r, ZxValue source, const char *const *keys,
                        size_t length) {
  ZxValue values[length];
  for (size_t i = 0; i < length; i++) {
    values[i] = field(r, source, keys[i]);
  }
  return zx_mesh_object(r, keys, values, length);
}

static int scope_matches(ZxRuntime *r, ZxValue read_scope, ZxValue origin,
                         ZxValue account, ZxValue client) {
  ZxValue scope = zx_call(r, read_scope, NULL, 0);
  return equal(r, origin, field(r, scope, "origin")) &&
         equal(r, account, field(r, scope, "accountId")) &&
         equal(r, client, field(r, scope, "clientId"));
}

static ZxValue start_records(ZxRuntime *r, ZxValue self, const ZxValue *args,
                             size_t n) {
  (void)self;
  if (n < 3) {
    return zx_void();
  }
  ZxValue options = args[0];
  ZxValue origin = zx_mesh_node_origin(r, field(r, options, "origin"));
  ZxValue app = field(r, options, "appId"), body = field(r, options, "body"),
          budget = field(r, options, "maxBytes");
  if (budget.type == ZX_VOID) {
    budget = zx_number(SYNC_REPLY_MAX);
  }
  ZxValue identity = field(r, options, "account");
  ZxValue account = field(r, identity, "accountId"),
          client = field(r, identity, "clientId");
  ZxValue device = field(r, options, "device"), key = field(r, device, "keyId"),
          public_key = field(r, device, "publicKey");
  ZxValue bound = field(r, options, "session");
  const char *session_keys[] = {"token", "serverTime", "loginTime", "expiresAt"};
  ZxValue session = snapshot(r, field(r, bound, "value"), session_keys, 4);
  ZxValue hint = field(r, options, "registered");
  if (hint.type != ZX_VOID && hint.type != ZX_NULL) {
    hint = snapshot(r, hint, registration_keys, 7);
  }
  const char *keys[] = {"origin", "app",        "body",         "maxBytes", "account",
                        "client", "device",     "devicePublic", "session",  "transport",
                        "sign",   "signDevice", "now",          "random",   "stage",
                        "id",     "replays"};
  ZxValue values[] = {origin,
                      app,
                      body,
                      budget,
                      account,
                      client,
                      key,
                      public_key,
                      session,
                      args[1],
                      field(r, options, "sign"),
                      field(r, device, "sign"),
                      field(r, options, "now"),
                      field(r, options, "random"),
                      zx_utf8(r, "registration"),
                      zx_number(0),
                      zx_number(0)};
  ZxValue state = zx_mesh_object(r, keys, values, sizeof values / sizeof *values);
  ZxValue retained[] = {state, hint};
  ZxRoots root = {r->roots, retained, sizeof retained / sizeof *retained};
  r->roots = &root;
  ZxValue now = clock_now(r, state);
  if (!zx_truth(origin)) {
    fail_code(r, state, 1);
  } else if (!zx_mesh_hex(account, 64)) {
    fail_code(r, state, 2);
  } else if (!plain(client) || !plain(app) || !zx_mesh_hex(key, 64) ||
             !zx_mesh_hex(public_key, MESH_MLDSA_PUBLIC_HEX) ||
             body.type != ZX_STRING || !body.heap->length ||
             !integer_between(budget, 1, SYNC_REPLY_MAX)) {
    fail_code(r, state, 3);
  } else if (!scope_matches(r, args[2], origin, account, client)) {
    fail_code(r, state, 2);
  } else if (!zx_mesh_session_valid(r, session, now)) {
    fail_code(r, state, 7);
  } else if (current_registration(r, state, hint, now.number)) {
    put(r, state, "cached", zx_boolean(1));
    send_sync(r, state);
  } else {
    send_registration(r, state);
  }
  r->roots = root.parent;
  const char *methods[] = {"poll", "cancel"};
  ZxValue functions[] = {zx_native_closure(r, poll_records, &state, 1),
                         zx_native_closure(r, cancel_records, &state, 1)};
  return zx_mesh_object(r, methods, functions, 2);
}

void zx_mesh_register_records(ZxRuntime *r) {
  zx_register_native(r, "mesh.startRecords", start_records);
}
