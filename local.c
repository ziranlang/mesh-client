/* Local Mesh request policy, reusing Photos' released node_policy contract.
 * JSON reading comes from the shared portable JSON core; I/O is injected. */
#include <ziran_value.h>
#include "../json/reader.h"
#include "../http/validation.h"
#include <string.h>

static zx_value get(zx_value object, const char *name) {
  if (zxv_equal(object, zxv_null()) ||
      !zxv_equal(zxv_typeof(object), zxv_string("object"))) {
    return zxv_undefined();
  }
  return zxv_get(object, zxv_string(name));
}

static void put(zx_value object, const char *name, zx_value value) {
  zxv_set(object, zxv_string(name), value);
}

static int is(zx_value value, const char *text) {
  return zxv_equal(value, zxv_string(text));
}

static zx_value error(const char *text) {
  return zxv_record("state", zxv_string("error"), "error", zxv_string(text));
}

static int lower_hex(zx_value value) {
  if (!zxv_is_string(value) || zxv_length(value) != 64) {
    return 0;
  }
  for (unsigned i = 0; i < 64; i++) {
    unsigned c = (unsigned)zxv_char_code(value, i);
    if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) {
      return 0;
    }
  }
  return 1;
}

static int local_origin(zx_value value) {
  if (!zxv_is_string(value) || zxv_length(value) > 27) {
    return 0;
  }
  char text[28];
  size_t size = (size_t)zxv_length(value);
  for (size_t i = 0; i < size; i++) {
    unsigned c = (unsigned)zxv_char_code(value, i);
    if (c < 33 || c > 126 || (c == '/' && i >= 7)) {
      return 0;
    }
    text[i] = (char)c;
  }
  text[size] = 0;
  return http_loopback_url(text);
}

/* Reject duplicate decoded keys, including escaped spellings, at every level. */
static zx_value unique_object(zx_value state, zx_value args) {
  zx_value pairs = zxv_get(args, zxv_number(0));
  zx_value object = zxv_object();
  if (zxv_length(pairs) > 1024) {
    put(state, "bad", zxv_boolean(1));
    return object;
  }
  for (size_t i = 0; i < zxv_length(pairs); i++) {
    zx_value pair = zxv_get(pairs, zxv_number(i));
    zx_value key = zxv_get(pair, zxv_number(0));
    for (size_t j = 0; j < i; j++) {
      zx_value prior = zxv_get(pairs, zxv_number(j));
      if (zxv_equal(key, zxv_get(prior, zxv_number(0)))) {
        put(state, "bad", zxv_boolean(1));
      }
    }
    zxv_set(object, key, zxv_get(pair, zxv_number(1)));
  }
  return object;
}

static int scopes_valid(zx_value scopes) {
  if (!zxv_is_array(scopes) || !zxv_length(scopes) || zxv_length(scopes) > 32) {
    return 0;
  }
  for (size_t i = 0; i < zxv_length(scopes); i++) {
    zx_value scope = zxv_get(scopes, zxv_number(i));
    if (!zxv_is_string(scope) || !zxv_length(scope) || zxv_length(scope) > 64) {
      return 0;
    }
  }
  return 1;
}

static zx_value local_policy(zx_value text, zx_value pin, zx_value scopes) {
  if (!zxv_is_string(text) || zxv_length(text) > 1048576 || !lower_hex(pin) ||
      !scopes_valid(scopes)) {
    return zxv_boolean(0);
  }
  zx_value state = zxv_record("bad", zxv_boolean(0));
  ZxJsonReadOptions options = zx_json_read_defaults();
  options.on_object = zxv_bind(unique_object, state);
  ZxJsonRead parsed = zx_json_read(text, &options);
  if (parsed.diagnostic.code != ZX_JSON_OK || zxv_truth(get(state, "bad"))) {
    return zxv_boolean(0);
  }
  zx_value root = parsed.value;
  if (!zxv_equal(get(root, "node_id"), pin)) {
    return zxv_boolean(0);
  }
  zx_value peers = get(root, "known_nodes");
  if (!zxv_is_array(peers) || zxv_length(peers) > 1024) {
    return zxv_boolean(0);
  }
  for (size_t i = 0; i < zxv_length(peers); i++) {
    zx_value policy = get(zxv_get(peers, zxv_number(i)), "sync");
    zx_value mode = get(policy, "direction"), apps = get(policy, "apps");
    if (!is(mode, "pull") && !is(mode, "push") && !is(mode, "bidirectional") &&
        !is(mode, "none")) {
      return zxv_boolean(0);
    }
    int matches = zxv_equal(apps, zxv_undefined());
    if (!matches) {
      if (!zxv_is_array(apps) || zxv_length(apps) > 1024) {
        return zxv_boolean(0);
      }
      matches = !zxv_length(apps);
      for (size_t a = 0; a < zxv_length(apps); a++) {
        zx_value app = zxv_get(apps, zxv_number(a));
        if (!zxv_is_string(app) || !zxv_length(app) || zxv_length(app) > 256) {
          return zxv_boolean(0);
        }
        for (size_t c = 0; c < zxv_length(app); c++) {
          if (!zxv_char_code(app, c)) {
            return zxv_boolean(0);
          }
        }
        if (is(app, "*")) {
          matches = 1;
        }
        for (size_t s = 0; s < zxv_length(scopes); s++) {
          if (zxv_equal(app, zxv_get(scopes, zxv_number(s)))) {
            matches = 1;
          }
        }
      }
    }
    if (matches && !is(mode, "pull") && !is(mode, "none")) {
      return zxv_boolean(0);
    }
  }
  return zxv_boolean(1);
}

static int current(zx_value scope) {
  return zxv_truth(zxv_call0(get(get(scope, "options"), "current")));
}

static zx_value wire(zx_value scope, const char *method, zx_value argument) {
  return zxv_call1(get(get(scope, "transport"), method), argument);
}

static int request_matches(zx_value scope, zx_value request) {
  zx_value origin = get(get(scope, "options"), "origin"), url = get(request, "url");
  if (!local_origin(origin) || !zxv_is_string(url)) {
    return 0;
  }
  zx_value prefix = zxv_concat(origin, zxv_string("/api/v1/"));
  if (zxv_length(url) < zxv_length(prefix) ||
      !zxv_equal(
          zxv_method2(url, "slice", zxv_number(0), zxv_number(zxv_length(prefix))),
          prefix)) {
    return 0;
  }
  for (size_t i = 0; i < zxv_length(url); i++) {
    unsigned c = (unsigned)zxv_char_code(url, i);
    if (c < 33 || c > 126 || c == '#' || c == '\\') {
      return 0;
    }
  }
  return 1;
}

static zx_value lookup(zx_value scope, zx_value id) {
  zx_value operations = get(scope, "operations");
  for (size_t i = 0; i < zxv_length(operations); i++) {
    zx_value op = zxv_get(operations, zxv_number(i));
    if (zxv_equal(get(op, "id"), id)) {
      return op;
    }
  }
  return zxv_undefined();
}

static void cancel_wire(zx_value scope, zx_value op) {
  zx_value reply = get(op, "reply"), id = get(reply, "id");
  if (!zxv_is_number(id)) {
    id = get(op, "wireId");
  }
  if (zxv_is_number(id)) {
    wire(scope, "cancel", id);
  }
}

static zx_value release(zx_value scope, zx_value op, zx_value result) {
  zx_value operations = get(scope, "operations");
  for (size_t i = 0; i < zxv_length(operations); i++) {
    if (zxv_equal(zxv_get(operations, zxv_number(i)), op)) {
      zxv_set(operations, zxv_number(i), zxv_undefined());
    }
  }
  return result;
}

static zx_value start(zx_value scope, zx_value args) {
  zx_value request = zxv_get(args, zxv_number(0)), options = get(scope, "options");
  if (!request_matches(scope, request) || !current(scope)) {
    return error("local_scope");
  }
  zx_value operations = get(scope, "operations");
  size_t slot = 0;
  while (slot < zxv_length(operations) &&
         !zxv_equal(zxv_get(operations, zxv_number(slot)), zxv_undefined())) {
    slot++;
  }
  if (slot >= 8) {
    return error("local_capacity");
  }
  double id = zxv_as_number(get(scope, "next")) + 1;
  if (id > 2147483647) {
    return error("local_capacity");
  }
  put(scope, "next", zxv_number(id));
  zx_value copy = get(zxv_json_parse_safe(zxv_json_stringify(request)), "value");
  put(copy, "localOnly", zxv_boolean(1));
  zx_value probe = zxv_record(
      "url", zxv_concat(get(options, "origin"), zxv_string("/api/v1/node")), "method",
      zxv_string("GET"), "body", zxv_string(""), "headers", zxv_array(), "timeout",
      zxv_number(30000), "maxBytes", zxv_number(1048576), "localOnly", zxv_boolean(1));
  zx_value op =
      zxv_record("id", zxv_number(id), "probe", zxv_boolean(1), "request", copy);
  zxv_set(operations, zxv_number(slot), op);
  put(op, "reply", wire(scope, "start", probe));
  if (!current(scope)) {
    cancel_wire(scope, op);
    return release(scope, op, error("local_scope"));
  }
  return zxv_record("state", zxv_string("started"), "id", zxv_number(id));
}

static zx_value poll(zx_value scope, zx_value args) {
  zx_value op = lookup(scope, zxv_get(args, zxv_number(0)));
  if (zxv_equal(op, zxv_undefined())) {
    return error("local_ticket");
  }
  if (!current(scope)) {
    cancel_wire(scope, op);
    return release(scope, op, error("local_scope"));
  }
  zx_value reply = get(op, "reply"), state = get(reply, "state");
  if (is(state, "started") || is(state, "pending")) {
    zx_value id = get(op, "wireId");
    if (is(state, "started")) {
      id = get(reply, "id");
    }
    if (!zxv_is_number(id)) {
      return release(scope, op, error("local_protocol"));
    }
    put(op, "wireId", id);
    reply = wire(scope, "poll", id);
    put(op, "reply", reply);
    state = get(reply, "state");
  }
  if (!current(scope)) {
    cancel_wire(scope, op);
    return release(scope, op, error("local_scope"));
  }
  if (is(state, "started") || is(state, "pending")) {
    return zxv_record("state", zxv_string("pending"));
  }
  if (!is(state, "done")) {
    return release(scope, op, reply);
  }
  double status = zxv_as_number(get(reply, "status"));
  if (status >= 300 && status < 400) {
    return release(scope, op, error("local_redirect"));
  }
  if (!zxv_truth(get(op, "probe"))) {
    return release(scope, op, reply);
  }
  zx_value options = get(scope, "options");
  if (status != 200 ||
      !zxv_truth(local_policy(get(reply, "body"), get(options, "nodeId"),
                              get(options, "blockedApps")))) {
    return release(scope, op, error("local_node_policy"));
  }
  if (!current(scope) || !request_matches(scope, get(op, "request"))) {
    return release(scope, op, error("local_scope"));
  }
  put(op, "probe", zxv_boolean(0));
  put(op, "wireId", zxv_undefined());
  zx_value execute = get(scope, "execute");
  put(op, "reply",
      zxv_equal(execute, zxv_undefined()) ? wire(scope, "start", get(op, "request"))
                                          : zxv_call1(execute, get(op, "request")));
  return zxv_record("state", zxv_string("pending"));
}

static zx_value cancel(zx_value scope, zx_value args) {
  zx_value op = lookup(scope, zxv_get(args, zxv_number(0)));
  if (zxv_equal(op, zxv_undefined())) {
    return error("local_ticket");
  }
  cancel_wire(scope, op);
  return release(scope, op, zxv_record("state", zxv_string("cancelled")));
}

static zx_value create_transport(zx_value options, zx_value transport,
                                 zx_value execute) {
  if (!local_origin(get(options, "origin")) || !lower_hex(get(options, "nodeId")) ||
      !scopes_valid(get(options, "blockedApps"))) {
    return zxv_undefined();
  }
  zx_value copy =
      zxv_record("origin", get(options, "origin"), "nodeId", get(options, "nodeId"),
                 "blockedApps", zxv_method0(get(options, "blockedApps"), "slice"),
                 "current", get(options, "current"));
  zx_value scope = zxv_record("options", copy, "transport", transport, "operations",
                              zxv_array(), "next", zxv_number(0));
  put(scope, "execute", execute);
  return zxv_record("start", zxv_bind(start, scope), "poll", zxv_bind(poll, scope),
                    "cancel", zxv_bind(cancel, scope));
}

static zx_value pinned_transport(zx_value options, zx_value transport) {
  return create_transport(options, transport, zxv_undefined());
}

static zx_value pinned_binary_transport(zx_value options, zx_value transport,
                                        zx_value execute) {
  return create_transport(options, transport, execute);
}

_Bool mesh_local_policy(const char *json, const char *pin,
                        ZX_ARRAY const char *blockedApps);
zx_value mesh_pinned_transport(zx_value options, zx_value transport);
zx_value mesh_pinned_binary_transport(zx_value options, zx_value transport,
                                      zx_value execute);

static void zx_module_init(void) {
  zxv_declared_public();
  zxv_export("mesh_local_policy", zxv_callback(local_policy));
  zxv_export("mesh_pinned_transport", zxv_callback(pinned_transport));
  zxv_export("mesh_pinned_binary_transport", zxv_callback(pinned_binary_transport));
}
