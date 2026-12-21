#ifndef ZIRAN_MESH_JSON_WIRE_H
#define ZIRAN_MESH_JSON_WIRE_H
#include "../json/host.h"
#include "../math/digits.h"
#include <math.h>
#include <stdlib.h>
#include <string.h>

/* Mesh's released JSON wire contract fixes decimal/exponent placement and
 * spells either zero as 0. The shared math core computes shortest digits;
 * the raw-data JSON codec owns traversal and quoting. */
static inline size_t zx_mesh_json_number(void *context, double value, char *output,
                                         size_t capacity) {
  (void)context;
  if (!isfinite(value)) {
    return 0;
  }
  if (value == 0) {
    if (!capacity) {
      return 0;
    }
    output[0] = '0';
    return 1;
  }
  char digits[18], text[40];
  int point, count = ziran_shortest_digits(fabs(value), digits, &point);
  unsigned at = 0;
  if (value < 0) {
    text[at++] = '-';
  }
  if (point > 21 || point <= -6) {
    text[at++] = digits[0];
    if (count > 1) {
      text[at++] = '.';
      for (int i = 1; i < count; i++) {
        text[at++] = digits[i];
      }
    }
    text[at++] = 'e';
    text[at++] = point > 0 ? '+' : '-';
    unsigned exponent = (unsigned)abs(point - 1);
    char reversed[3];
    int length = 0;
    do {
      reversed[length++] = (char)('0' + exponent % 10);
      exponent /= 10;
    } while (exponent);
    while (length) {
      text[at++] = reversed[--length];
    }
  } else if (point <= 0) {
    text[at++] = '0';
    text[at++] = '.';
    for (int i = 0; i < -point; i++) {
      text[at++] = '0';
    }
    for (int i = 0; i < count; i++) {
      text[at++] = digits[i];
    }
  } else {
    for (int i = 0; i < point || i < count; i++) {
      if (i == point) {
        text[at++] = '.';
      }
      text[at++] = i < count ? digits[i] : '0';
    }
  }
  if (at > capacity) {
    return 0;
  }
  memcpy(output, text, at);
  return at;
}

static inline ZxValue zx_mesh_json_write(ZxRuntime *r, ZxValue value) {
  ZiranJsonHostResult result =
      ziran_json_host_write_number_format(r, value, zx_mesh_json_number, NULL);
  if (result.error) {
    zx_error("Mesh message contains invalid JSON data: %s", result.error);
  }
  return result.value;
}
#endif
