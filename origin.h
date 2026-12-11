#ifndef ZIRAN_MESH_ORIGIN_H
#define ZIRAN_MESH_ORIGIN_H

#include <stdint.h>

enum { REQUEST_CAPACITY = 1024 * 1024 };

static int hex_digit(unsigned char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int host_char(unsigned char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         c == '-' || c == '.';
}

static int matches(const char *text, uint32_t start, const char *word, uint32_t size) {
  for (uint32_t i = 0; i < size; i++) {
    if (text[start + i] != word[i]) {
      return 0;
    }
  }
  return 1;
}

static int loopback_host(const char *text, uint32_t start, uint32_t end) {
  const uint32_t length = end - start;
  return (length == 9 && matches(text, start, "localhost", 9)) ||
         (length == 9 && matches(text, start, "127.0.0.1", 9)) ||
         (length == 5 && matches(text, start, "[::1]", 5));
}

/* The Entity origin policy is shared by portable callers and native clients.
   Accepted origins are ASCII. Return their length without a trailing slash. */
static uint32_t node_origin(const char *request, uint32_t request_size) {
  uint32_t length = request_size;
  if (length > 0 && request[length - 1] == '/') {
    length--;
  }
  int secure = 0;
  uint32_t start = 0;
  if (length >= 8 && matches(request, 0, "https://", 8)) {
    secure = 1;
    start = 8;
  } else if (length >= 7 && matches(request, 0, "http://", 7)) {
    start = 7;
  } else {
    return 0;
  }
  if (length <= start) {
    return 0;
  }
  uint32_t end = start;
  if (request[start] == '[') {
    end++;
    while (end < length && request[end] != ']') {
      if (!hex_digit((unsigned char)request[end]) && request[end] != ':') {
        return 0;
      }
      end++;
    }
    if (end >= length || end - start <= 2) {
      return 0;
    }
    end++;
  } else {
    while (end < length && request[end] != ':') {
      if (!host_char((unsigned char)request[end])) {
        return 0;
      }
      end++;
    }
  }
  if (end == start || request[start] == '.' || request[start] == '-' ||
      request[end - 1] == '.' || request[end - 1] == '-') {
    return 0;
  }
  if (!secure && !loopback_host(request, start, end)) {
    return 0;
  }
  if (end < length) {
    if (request[end] != ':' || end + 1 == length) {
      return 0;
    }
    int32_t port = 0;
    for (uint32_t i = end + 1; i < length; i++) {
      const int32_t digit = (int32_t)(unsigned char)request[i] - '0';
      if (digit < 0 || digit > 9 || port > 65535) {
        return 0;
      }
      port = port * 10 + digit;
    }
    if (port < 1 || port > 65535) {
      return 0;
    }
  }
  return length;
}

#endif
