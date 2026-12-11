#include "origin.h"
#include <stdlib.h>
#include <ziran_value.h>

/* The Mesh base URL contract also accepts private IPv4 and paths. */
static int boundary(const char *text, uint32_t size, uint32_t index) {
  return index >= size || text[index] == ':' || text[index] == '/' ||
         text[index] == '?' || text[index] == '#';
}

static int private_ipv4(const char *host, uint32_t size) {
  uint32_t index = 0;
  unsigned octets[4];
  for (unsigned part = 0; part < 4; part++) {
    unsigned value = 0;
    unsigned digits = 0;
    while (index < size && host[index] >= '0' && host[index] <= '9') {
      value = value * 10 + (unsigned)(host[index++] - '0');
      if (++digits > 3 || value > 255) {
        return 0;
      }
    }
    if (!digits) {
      return 0;
    }
    octets[part] = value;
    if (part < 3 && (index == size || host[index++] != '.')) {
      return 0;
    }
  }
  return boundary(host, size, index) &&
         (octets[0] == 10 || (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31) ||
          (octets[0] == 192 && octets[1] == 168) ||
          (octets[0] == 169 && octets[1] == 254));
}

static uint32_t scheme_length(const char *text, uint32_t size) {
  if (size >= 8 && matches(text, 0, "https://", 8)) {
    return 8;
  }
  return size >= 7 && matches(text, 0, "http://", 7) ? 7 : 0;
}

static int url_valid(const char *text, uint32_t size, uint32_t scheme) {
  if (scheme == 8) {
    return size > 8;
  }
  const char *host = text + scheme;
  uint32_t length = size - scheme;
  return (length >= 9 && boundary(host, length, 9) &&
          (matches(host, 0, "localhost", 9) || matches(host, 0, "127.0.0.1", 9))) ||
         private_ipv4(host, length);
}

/* Both validators reject non-ASCII and whitespace. Check before narrowing
   UTF-16 units, so a non-ASCII character cannot alias a valid host byte. */
static char *ascii_base(zx_value text) {
  double length = zxv_length(text);
  if (!length || length >= REQUEST_CAPACITY) {
    return NULL;
  }
  char *bytes = malloc((size_t)length);
  if (!bytes) {
    zxv_throw(zxv_string("out of memory"));
  }
  for (uint32_t i = 0; i < length; i++) {
    unsigned unit = (unsigned)zxv_char_code(text, i);
    if (unit <= 32 || unit >= 127) {
      free(bytes);
      return NULL;
    }
    bytes[i] = (char)unit;
  }
  return bytes;
}

static zx_value slice(zx_value text, uint32_t start, uint32_t end) {
  return zxv_method2(text, "slice", zxv_number(start), zxv_number(end));
}

zx_value zx_mesh_origin(zx_value value) {
  zx_value text = zxv_to_string(value);
  char *base = ascii_base(text);
  if (!base) {
    return zxv_string("");
  }
  uint32_t size = node_origin(base, (uint32_t)zxv_length(text));
  free(base);
  return slice(text, 0, size);
}

/* A missing scheme is a valid result for a local Mesh base. */
static int scheme_for(zx_value text) {
  char *base = ascii_base(text);
  if (!base) {
    return -1;
  }
  uint32_t size = (uint32_t)zxv_length(text);
  uint32_t scheme = scheme_length(base, size);
  int valid = url_valid(base, size, scheme);
  free(base);
  return valid ? (int)scheme : -1;
}

zx_value zx_mesh_url_valid(zx_value value) {
  return zxv_boolean(scheme_for(zxv_to_string(value)) >= 0);
}

zx_value zx_mesh_normalize_url(zx_value value) {
  zx_value text = zxv_to_string(value);
  int scheme = scheme_for(text);
  if (scheme < 0 || (!scheme && zxv_length(text) > REQUEST_CAPACITY - 7)) {
    return zxv_undefined();
  }
  return scheme ? text : zxv_concat(zxv_string("http://"), text);
}

static zx_value join(zx_value base, zx_value path, int websocket, zx_value encode,
                     zx_value decode) {
  base = zxv_to_string(base);
  int scheme = scheme_for(base);
  if (scheme < 0 || (websocket && !scheme)) {
    return zxv_undefined();
  }
  path = zxv_to_string(path);
  uint32_t size = (uint32_t)zxv_length(base);
  if (!zxv_length(path) || zxv_char_code(path, 0) != '/' ||
      size + zxv_length(path) > REQUEST_CAPACITY - 2) {
    return zxv_undefined();
  }
  /* The wire limits count UTF-8 bytes before the base is trimmed. */
  zx_value bytes = zxv_call1(encode, path);
  if (size + zxv_length(bytes) > REQUEST_CAPACITY - 2) {
    return zxv_undefined();
  }
  while (size && zxv_char_code(base, size - 1) == '/') {
    size--;
  }
  if (websocket && size + zxv_length(bytes) >= 2048) {
    return zxv_undefined();
  }
  zx_value joined = zxv_concat(slice(base, 0, size), zxv_call1(decode, bytes));
  if (!websocket) {
    return joined;
  }
  /* The original WebSocket API first joins into a NUL-terminated buffer,
     then checks the scheme again in case trimming removed its slashes. */
  zx_value prefix = scheme == 8 ? zxv_string("https://") : zxv_string("http://");
  if (!zxv_equal(slice(joined, 0, (uint32_t)scheme), prefix)) {
    return zxv_undefined();
  }
  double end = zxv_as_number(zxv_method1(joined, "indexOf", zxv_char(0)));
  if (end < 0) {
    end = zxv_length(joined);
  }
  zx_value protocol = scheme == 8 ? zxv_string("wss://") : zxv_string("ws://");
  return zxv_concat(protocol, slice(joined, (uint32_t)scheme, (uint32_t)end));
}

zx_value zx_mesh_join_url(zx_value base, zx_value path, zx_value encode,
                          zx_value decode) {
  return join(base, path, 0, encode, decode);
}

zx_value zx_mesh_join_websocket_url(zx_value base, zx_value path, zx_value encode,
                                    zx_value decode) {
  return join(base, path, 1, encode, decode);
}
