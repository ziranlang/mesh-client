#include "../json-wire.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

int main(void) {
  ZxRuntime r = {0};
  const double values[] = {
      0, -0.0, 1000, 1e20, 1e21, 1e-6, 1e-7, 9007199254740991.0, 1700000000.125};
  for (size_t i = 0; i < sizeof values / sizeof *values; i++) {
    ZxValue text = zx_mesh_json_write(&r, zx_number(values[i]));
    assert(!ziran_json_host_read(&r, text).error);
    char *bytes = zx_to_utf8(&r, text);
    puts(bytes);
    free(bytes);
  }
  uint64_t state = UINT64_C(0x42696e6172793634);
  for (unsigned i = 0; i < 20000; i++) {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    double value;
    memcpy(&value, &state, sizeof value);
    if (isfinite(value)) {
      ZxValue text = zx_mesh_json_write(&r, zx_number(value));
      char *bytes = zx_to_utf8(&r, text);
      puts(bytes);
      free(bytes);
    }
  }
  zx_dispose(&r);
  return 0;
}
