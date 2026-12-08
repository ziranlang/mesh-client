// Entity's node-origin contract and the separate Mesh client URL primitives
// ported from packages/mesh-client/url.zi in the original Ziran source.
#include <c_service.h>

static void copy_text(char *reply, const char *text, uint32_t size) {
  for (uint32_t i = 0; i < size; i++) {
    reply[i] = text[i];
  }
}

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

/* Validates one request as an Entity node origin and writes the trimmed
   origin into the reply. Returns the reply length, -1 when the reply is
   too small, and 0 for an invalid origin. */
static int32_t node_origin(const char *request, uint32_t request_size, char *reply,
                           uint32_t reply_capacity) {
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
  if (length > reply_capacity) {
    return -1;
  }
  copy_text(reply, request, length);
  return (int32_t)length;
}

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
  for (uint32_t i = 0; i < size; i++) {
    const unsigned char byte = (unsigned char)text[i];
    if (byte <= 32 || byte >= 127) {
      return 0;
    }
  }
  if (scheme == 8) {
    return size > 8;
  }
  const char *host = text + scheme;
  uint32_t length = size - scheme;
  return (length >= 9 && boundary(host, length, 9) &&
          (matches(host, 0, "localhost", 9) || matches(host, 0, "127.0.0.1", 9))) ||
         private_ipv4(host, length);
}

static int32_t normalize_url(const char *text, uint32_t size, uint32_t scheme,
                             char *reply, uint32_t capacity) {
  uint32_t prefix = scheme == 0 ? 7 : 0;
  if (size + prefix > capacity) {
    return -1;
  }
  if (prefix) {
    copy_text(reply, "http://", prefix);
  }
  copy_text(reply + prefix, text, size);
  return (int32_t)(size + prefix);
}

static int32_t join_url(const char *base, uint32_t base_size, uint32_t scheme,
                        const char *path, uint32_t path_size, int websocket,
                        char *reply, uint32_t capacity) {
  if (!path_size || path[0] != '/') {
    return 0;
  }
  while (base_size && base[base_size - 1] == '/') {
    base_size--;
  }
  uint32_t prefix = 0;
  const char *protocol = "";
  if (websocket) {
    // JoinWebSocketUrl first joins into a 2048-byte NUL-terminated buffer.
    if (!scheme || base_size + path_size >= 2048) {
      return 0;
    }
    uint32_t end = 0;
    while (end < path_size && path[end] != 0) {
      end++;
    }
    path_size = end;
    protocol = scheme == 8 ? "wss://" : "ws://";
    prefix = scheme - 2;
    // A base consisting of a scheme followed by slashes can become shorter
    // than the scheme when trimmed. Match the scheme in the joined bytes.
    uint32_t missing = base_size < scheme ? scheme - base_size : 0;
    if (missing) {
      if (path_size < missing || !matches(path, 0, "//", missing)) {
        return 0;
      }
      path += missing;
      path_size -= missing;
      base_size = scheme;
    }
    base += scheme;
    base_size -= scheme;
  }
  uint32_t length = prefix + base_size + path_size;
  if (length > capacity) {
    return -1;
  }
  copy_text(reply, protocol, prefix);
  copy_text(reply + prefix, base, base_size);
  copy_text(reply + prefix + base_size, path, path_size);
  return (int32_t)length;
}

int32_t zx_mesh_request(const char *request, uint32_t request_size, char *reply,
                        uint32_t reply_capacity) {
  if (!request_size) {
    return -1;
  }
  char action = request[0];
  const char *text = request + 1;
  uint32_t size = request_size - 1;
  if (action == 'O') {
    return node_origin(text, size, reply, reply_capacity);
  }
  uint32_t base_size = size;
  if (action == 'J' || action == 'W') {
    base_size = 0;
    while (base_size < size && text[base_size] != 0) {
      base_size++;
    }
    if (base_size == size) {
      return 0;
    }
  }
  uint32_t scheme = scheme_length(text, base_size);
  if (!url_valid(text, base_size, scheme)) {
    return 0;
  }
  if (action == 'V') {
    if (!reply_capacity) {
      return -1;
    }
    reply[0] = '1';
    return 1;
  }
  if (action == 'N') {
    return normalize_url(text, size, scheme, reply, reply_capacity);
  }
  if (action == 'J' || action == 'W') {
    return join_url(text, base_size, scheme, text + base_size + 1, size - base_size - 1,
                    action == 'W', reply, reply_capacity);
  }
  return -1;
}
