#include "origin.h"
#include "wire.h"
#include <stdlib.h>

ZxValue zx_mesh_node_origin(ZxRuntime *r, ZxValue value) {
  size_t size;
  char *text = zx_to_utf8_bytes(r, value, &size);
  uint32_t length = 0;
  if (size < REQUEST_CAPACITY) {
    length = node_origin(text, (uint32_t)size);
  }
  ZxValue result = zx_utf8_bytes(r, text, (size_t)length);
  free(text);
  return result;
}

void zx_mesh_register(ZxRuntime *r, void *platform) {
  (void)platform;
  zx_mesh_register_login(r);
  zx_mesh_register_keys(r);
  zx_mesh_register_backup(r);
  zx_mesh_register_backup_operation(r);
  zx_mesh_register_backup_wire(r);
  zx_mesh_register_policy(r);
  zx_mesh_register_release(r);
  zx_mesh_register_envelope(r);
  zx_mesh_register_account(r);
  zx_mesh_register_social(r);
  zx_mesh_register_sync(r);
  zx_mesh_register_record(r);
  zx_mesh_register_records(r);
  zx_mesh_register_events(r);
  zx_mesh_register_rewards(r);
  zx_mesh_register_entity(r);
  zx_mesh_register_device(r);
  zx_mesh_register_storage(r);
  zx_mesh_register_inbe(r);
  zx_mesh_register_inbe_sync(r);
  zx_mesh_register_authorization(r);
  zx_mesh_register_client_id(r);
  zx_mesh_register_account_request(r);
}
