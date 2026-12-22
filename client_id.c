#include "wire.h"

static ZxValue get(ZxRuntime *r, ZxValue object, const char *name) {
  return zx_get(r, object, zx_utf8(r, name));
}

static ZxValue invoke(ZxRuntime *r, ZxValue object, const char *name,
                      const ZxValue *args, size_t count) {
  return zx_call(r, get(r, object, name), args, count);
}

static int hex32(ZxValue text) {
  if (text.type != ZX_STRING) {
    zx_error("bytes.isHex requires a string");
  }
  return text.heap->length == 32 && zx_hex_valid(text.heap->text, 32);
}

static ZxValue state(ZxRuntime *r, const char *name) {
  const char *keys[] = {"state"};
  ZxValue values[] = {zx_utf8(r, name)};
  return zx_mesh_object(r, keys, values, 1);
}

static ZxValue failure(ZxRuntime *r, const char *error) {
  const char *keys[] = {"state", "error"};
  ZxValue values[] = {zx_utf8(r, "error"), zx_utf8(r, error)};
  return zx_mesh_object(r, keys, values, 2);
}

static ZxValue ready(ZxRuntime *r, ZxValue saved) {
  ZxValue text = get(r, saved, "text");
  if (!zx_truth(get(r, saved, "ok")) || zx_truth(get(r, saved, "missing")) ||
      !hex32(text)) {
    return failure(r, "client-id");
  }
  const char *keys[] = {"state", "id"};
  ZxValue values[] = {zx_utf8(r, "ready"), text};
  return zx_mesh_object(r, keys, values, 2);
}

/* Each use makes the key again: storage and random are caller code. */
static ZxValue key(ZxRuntime *r) {
  return zx_utf8(r, "client.id");
}

static ZxValue read_id(ZxRuntime *r, ZxValue storage) {
  ZxValue name = key(r);
  return invoke(r, storage, "read", &name, 1);
}

static ZxValue poll(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)args;
  (void)n;
  ZxValue record = self.heap->items[0];
  ZxValue storage = record.heap->items[0], random = record.heap->items[1];
  ZxValue write = record.heap->items[2];
  if (write.type != ZX_VOID) {
    if (zx_truth(invoke(r, write, "failed", NULL, 0))) {
      record.heap->items[2] = zx_void();
      return failure(r, "write");
    }
    if (!zx_truth(invoke(r, write, "done", NULL, 0)) &&
        !zx_truth(invoke(r, record.heap->items[2], "conflict", NULL, 0))) {
      return state(r, "pending");
    }
    record.heap->items[2] = zx_void();
    return ready(r, read_id(r, storage));
  }
  ZxValue saved = read_id(r, storage);
  if (!zx_truth(get(r, saved, "ok"))) {
    ZxRoots root = {r->roots, &saved, 1};
    r->roots = &root;
    int waiting = !zx_truth(invoke(r, storage, "failed", NULL, 0)) &&
                  !zx_truth(invoke(r, storage, "ready", NULL, 0));
    r->roots = root.parent;
    return waiting ? state(r, "pending") : failure(r, "client-id");
  }
  if (!zx_truth(get(r, saved, "missing"))) {
    return hex32(get(r, saved, "text")) ? ready(r, saved) : failure(r, "client-id");
  }
  ZxValue id = zx_call(r, random, NULL, 0);
  if (!hex32(id)) {
    return failure(r, "random");
  }
  const char *keys[] = {"missing"};
  ZxValue values[] = {zx_boolean(1)};
  ZxValue input[] = {key(r), id, zx_mesh_object(r, keys, values, 1)};
  ZxValue accepted = invoke(r, storage, "writeIf", input, 3);
  record.heap->items[2] = accepted;
  return accepted.type == ZX_VOID ? failure(r, "write") : state(r, "pending");
}

static ZxValue client_identity(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  ZxValue items[] = {n ? a[0] : zx_void(), n > 1 ? a[1] : zx_void(), zx_void()};
  ZxValue record = zx_array(r, items, 3);
  const char *keys[] = {"poll"};
  ZxValue values[] = {zx_native_closure(r, poll, &record, 1)};
  return zx_mesh_object(r, keys, values, 1);
}

void zx_mesh_register_client_id(ZxRuntime *r) {
  zx_register_native(r, "mesh.clientIdentity", client_identity);
}
