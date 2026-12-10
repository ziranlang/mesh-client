#include "wire.h"
#include "zx/heap.h"

static ZxValue event_url(ZxRuntime *r, ZxValue origin) {
  if (!origin.heap->length) {
    return zx_void();
  }
  const uint16_t *text = origin.heap->text;
  int secure = zx_mesh_match(text, origin.heap->length, "https://");
  size_t prefix = secure ? 8 : 7, length = origin.heap->length;
  while (length && text[length - 1] == '/') {
    length--;
  }
  ZxValue base = zx_binary(r, 0, zx_utf8(r, secure ? "wss://" : "ws://"),
                           zx_string(r, text + prefix, length - prefix));
  return zx_binary(r, 0, base, zx_utf8(r, "/api/v1/sync/ws"));
}

static ZxValue native_url(ZxRuntime *r, ZxValue self, const ZxValue *args,
                          size_t count) {
  (void)self;
  return count ? event_url(r, zx_mesh_node_origin(r, args[0])) : zx_void();
}

static ZxValue field_text(ZxRuntime *r, const ZxHeap *json, const char *name,
                          size_t capacity) {
  size_t at = zx_json_field_at(json, 0, name);
  if (at >= json->length || json->text[at] != '"') {
    return zx_void();
  }
  size_t start = ++at;
  while (at < json->length && json->text[at] != '"' && at - start < capacity) {
    uint16_t c = json->text[at++];
    if (c < 33 || c >= 127 || c == '\\') {
      return zx_void();
    }
  }
  return at < json->length && json->text[at] == '"' && at > start &&
                 at - start < capacity
             ? zx_string(r, json->text + start, at - start)
             : zx_void();
}

static const char *event_kind(ZxRuntime *r, ZxValue value, ZxValue account,
                              double *version) {
  if (value.type != ZX_STRING || !zx_mesh_hex(account, 64) ||
      !zx_mesh_json_complete(value.heap)) {
    return "invalid";
  }
  const ZxHeap *json = value.heap;
  ZxValue type = field_text(r, json, "type", 32);
  ZxValue owner = field_text(r, json, "user_id_hash", 65);
  if (type.type == ZX_VOID || !zx_mesh_hex(owner, 64) ||
      memcmp(owner.heap->text, account.heap->text, 64 * sizeof(uint16_t))) {
    return "invalid";
  }
  double number = zx_mesh_json_unsigned(json, "server_version");
  if (number < 0) {
    return "invalid";
  }
  *version = number;
  if (zx_mesh_text_is(type, "sync_ready")) {
    return "ready";
  }
  return zx_mesh_text_is(type, "sync_changed") ? "changed" : "invalid";
}

static ZxValue parse_event(ZxRuntime *r, ZxValue json, ZxValue account) {
  double version = 0;
  const char *kind = event_kind(r, json, account, &version);
  const char *keys[] = {"kind", "serverVersion"};
  ZxValue values[] = {zx_utf8(r, kind), zx_number(version)};
  return zx_mesh_object(r, keys, values, 2);
}

static ZxValue native_parse(ZxRuntime *r, ZxValue self, const ZxValue *args,
                            size_t count) {
  (void)self;
  return parse_event(r, count > 0 ? args[0] : zx_void(),
                     count > 1 ? args[1] : zx_void());
}

static ZxValue event_error(ZxRuntime *r, ZxValue code) {
  const char *keys[] = {"state", "code"};
  ZxValue values[] = {zx_utf8(r, "error"), code};
  return zx_mesh_object(r, keys, values, 2);
}

static ZxValue call_host(ZxRuntime *r, ZxValue host, const char *name) {
  return zx_call(r, zx_mesh_field(r, host, name), NULL, 0);
}

static ZxValue receive_event(ZxRuntime *r, ZxValue host, ZxValue url, ZxValue now) {
  ZxValue session = call_host(r, host, "readSession");
  if (!zx_mesh_live_bearer(r, session, now)) {
    ZxValue code = call_host(r, host, "refreshSession");
    if (code.type != ZX_VOID) {
      return event_error(r, code);
    }
  }
  for (int attempt = 0; attempt < 2; attempt++) {
    session = call_host(r, host, "readSession");
    ZxValue args[] = {url, zx_mesh_field(r, session, "token")};
    ZxRoots arguments = {r->roots, args, 2};
    r->roots = &arguments;
    ZxValue reply = zx_call(r, zx_mesh_field(r, host, "receive"), args, 2);
    r->roots = arguments.parent;
    double status = zx_mesh_field(r, reply, "status").number;
    if (zx_truth(zx_mesh_field(r, reply, "ok")) && status == 200) {
      ZxValue body = zx_mesh_field(r, reply, "body");
      ZxRoots roots = {r->roots, &body, 1};
      r->roots = &roots;
      ZxValue account = call_host(r, host, "readAccount");
      r->roots = roots.parent;
      ZxValue event = parse_event(r, body, account);
      if (zx_mesh_text_is(zx_mesh_field(r, event, "kind"), "invalid")) {
        return event_error(r, zx_number(3));
      }
      const char *keys[] = {"state", "event"};
      ZxValue values[] = {zx_utf8(r, "ready"), event};
      return zx_mesh_object(r, keys, values, 2);
    }
    if (status != 401) {
      return event_error(r, zx_number(6));
    }
    ZxValue empty = zx_mesh_empty_session(r);
    ZxRoots session_root = {r->roots, &empty, 1};
    r->roots = &session_root;
    zx_call(r, zx_mesh_field(r, host, "writeSession"), &empty, 1);
    r->roots = session_root.parent;
    if (attempt == 0) {
      ZxValue code = call_host(r, host, "refreshSession");
      if (code.type != ZX_VOID) {
        return event_error(r, code);
      }
    }
  }
  return event_error(r, zx_number(7));
}

static ZxValue wait_for_event(ZxRuntime *r, ZxValue self, const ZxValue *args,
                              size_t count) {
  (void)self;
  if (count < 2) {
    return zx_void();
  }
  ZxValue origin = zx_mesh_node_origin(r, args[0]), host = args[1];
  ZxRoots roots = {r->roots, &origin, 1};
  r->roots = &roots;
  ZxValue now = call_host(r, host, "now");
  ZxValue result;
  if (!origin.heap->length || origin.heap->length >= 512) {
    result = event_error(r, zx_number(1));
  } else {
    origin = event_url(r, origin);
    result = receive_event(r, host, origin, now);
  }
  r->roots = roots.parent;
  return result;
}

void zx_mesh_register_events(ZxRuntime *r) {
  zx_register_native(r, "mesh.eventUrl", native_url);
  zx_register_native(r, "mesh.parseRemoteEvent", native_parse);
  zx_register_native(r, "mesh.waitForEvent", wait_for_event);
}
