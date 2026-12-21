#include "wire.h"
#include "zx/heap.h"
#include "json-wire.h"

static ZxValue reward_body(ZxRuntime *r, ZxValue reward) {
  if (!zx_mesh_identifier(reward, 1, 64)) {
    return zx_void();
  }
  const char *keys[] = {"reward"};
  return zx_mesh_json_write(r, zx_mesh_object(r, keys, &reward, 1));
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

ZxValue zx_mesh_parse_reward_claim(ZxRuntime *r, ZxValue value) {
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
  return count ? zx_mesh_parse_reward_claim(r, args[0]) : zx_void();
}

static ZxValue start_reward(ZxRuntime *r, ZxValue self, const ZxValue *args,
                            size_t count) {
  (void)self;
  if (count < 3) {
    return zx_void();
  }
  const char *keys[] = {"method", "path", "body"};
  ZxValue values[] = {zx_utf8(r, "POST"), zx_utf8(r, "/api/v1/rewards"),
                      reward_body(r, args[1])};
  return zx_mesh_start_account_operation(r, args[0], zx_mesh_object(r, keys, values, 3),
                                         args[2], 1);
}

void zx_mesh_register_rewards(ZxRuntime *r) {
  zx_register_native(r, "mesh.rewardNameValid", native_valid);
  zx_register_native(r, "mesh.buildRewardBody", native_body);
  zx_register_native(r, "mesh.parseRewardClaim", native_parse);
  zx_register_native(r, "mesh.startRewardClaim", start_reward);
}
