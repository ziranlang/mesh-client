/* Caller callbacks can collect: the key of a new client id must survive them. */
#include "zx/heap.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

void zx_mesh_register_client_id(ZxRuntime *);

static const char identity[] = "00112233445566778899aabbccddeeff";
static char saved_key[64];

static int is(ZxRuntime *r, ZxValue value, const char *expected) {
  return value.type == ZX_STRING && zx_same_value(value, zx_utf8(r, expected));
}

/* Collects, then puts other text where the collection freed memory. */
static void churn(ZxRuntime *r) {
  zx_collect(r);
  for (int i = 0; i < 64; i++) {
    char other[32];
    snprintf(other, sizeof other, "other %d", i);
    zx_utf8(r, other);
  }
}

static ZxValue no(ZxRuntime *r, ZxValue fn, const ZxValue *args, size_t n) {
  (void)fn;
  (void)args;
  (void)n;
  churn(r);
  return zx_boolean(0);
}

static ZxValue yes(ZxRuntime *r, ZxValue fn, const ZxValue *args, size_t n) {
  no(r, fn, args, n);
  return zx_boolean(1);
}

static ZxValue random_id(ZxRuntime *r, ZxValue fn, const ZxValue *args, size_t n) {
  no(r, fn, args, n);
  return zx_utf8(r, identity);
}

static ZxValue read_text(ZxRuntime *r, ZxValue fn, const ZxValue *args, size_t n) {
  (void)fn;
  assert(n == 1 && is(r, args[0], "client.id"));
  int missing = strcmp(saved_key, "client.id") != 0;
  ZxValue keys[] = {zx_utf8(r, "ok"), zx_utf8(r, "missing"), zx_utf8(r, "text")};
  ZxValue values[] = {zx_boolean(1), zx_boolean(missing), zx_utf8(r, identity)};
  return zx_object(r, keys, values, 3);
}

static ZxValue write_if(ZxRuntime *r, ZxValue fn, const ZxValue *args, size_t n) {
  (void)fn;
  assert(n == 3 && is(r, args[0], "client.id") && is(r, args[1], identity));
  strcpy(saved_key, "client.id");
  ZxValue keys[] = {zx_utf8(r, "failed"), zx_utf8(r, "done"), zx_utf8(r, "conflict")};
  ZxValue values[] = {zx_native_closure(r, no, NULL, 0),
                      zx_native_closure(r, yes, NULL, 0),
                      zx_native_closure(r, no, NULL, 0)};
  return zx_object(r, keys, values, 3);
}

int main(void) {
  static ZxRuntime r;
  ZxValue live[4] = {0};
  ZxRoots roots = {NULL, live, 4};
  r.roots = &roots;
  zx_mesh_register_client_id(&r);
  ZxValue keys[] = {zx_utf8(&r, "read"), zx_utf8(&r, "writeIf"), zx_utf8(&r, "failed"),
                    zx_utf8(&r, "ready")};
  ZxValue values[] = {zx_native_closure(&r, read_text, NULL, 0),
                      zx_native_closure(&r, write_if, NULL, 0),
                      zx_native_closure(&r, no, NULL, 0),
                      zx_native_closure(&r, no, NULL, 0)};
  live[0] = zx_object(&r, keys, values, 4);
  live[1] = zx_native_closure(&r, random_id, NULL, 0);
  live[2] = zx_call(&r, zx_native(&r, zx_utf8(&r, "mesh.clientIdentity")), live, 2);
  const char *states[] = {"pending", "ready"};
  for (int i = 0; i < 2; i++) {
    live[3] = zx_call(&r, zx_get(&r, live[2], zx_utf8(&r, "poll")), NULL, 0);
    assert(is(&r, zx_get(&r, live[3], zx_utf8(&r, "state")), states[i]));
  }
  assert(is(&r, zx_get(&r, live[3], zx_utf8(&r, "id")), identity));
  puts("PASS client id across collections");
  return 0;
}
