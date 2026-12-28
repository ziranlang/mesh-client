#include "wire.h"
#include "ziran_crypto.h"
#include "json-wire.h"
#include <stdlib.h>

static const double integer_limit = 9007199254740991.0;
static const double server_clock_limit = 9007199254740691.0;
static const double telegram_id_limit = 4503599627370495.0;

enum {
  GRANT_LIFETIME = 2592000,
  SCOPE_LIMIT = 16,
  KEY_ENVELOPE_LIMIT = 16384,
  AUDIENCE_LIMIT = 512,
  INIT_DATA_LIMIT = 16384,
  TRANSACTION_EXPIRY = 300,
  SERVER_CLOCK_WINDOW = 86400,
  OWNER_MESSAGE_MAX = 2048,
  OWNER_HEADER_MAX = 8192,
  REQUEST_TIMEOUT = 30000,
  OWNER_REPLY_MAX = 5242880,
  URL_MAX = 2047
};

static const char registration_path[] = "/api/v1/account/devices";

typedef struct {
  uint16_t *text;
  size_t length, capacity;
} Text;

static void units(Text *out, const uint16_t *text, size_t length) {
  if (out->length + length > out->capacity) {
    size_t capacity = out->capacity ? out->capacity : 256;
    while (capacity < out->length + length) {
      capacity *= 2;
    }
    uint16_t *grown = realloc(out->text, capacity * sizeof *grown);
    if (!grown) {
      zx_error("out of memory");
    }
    out->text = grown;
    out->capacity = capacity;
  }
  memcpy(out->text + out->length, text, length * sizeof *text);
  out->length += length;
}

static void ascii(Text *out, const char *text) {
  for (size_t i = 0; text[i]; i++) {
    uint16_t unit = (unsigned char)text[i];
    units(out, &unit, 1);
  }
}

static void value(ZxRuntime *r, Text *out, ZxValue item) {
  ZxValue text = item.type == ZX_STRING ? item : zx_text(r, item);
  units(out, text.heap->text, text.heap->length);
}

static ZxValue finish(ZxRuntime *r, Text *out) {
  ZxValue result = zx_string(r, out->text, out->length);
  free(out->text);
  *out = (Text){0};
  return result;
}

static ZxValue get(ZxRuntime *r, ZxValue object, const char *name) {
  return zx_get(r, object, zx_utf8(r, name));
}

static ZxValue arg(const ZxValue *a, size_t n, size_t i) {
  return i < n ? a[i] : zx_void();
}

static double number(ZxValue item) {
  if (item.type != ZX_NUMBER) {
    zx_error("numeric operator requires numbers");
  }
  return item.number;
}

static int same(ZxRuntime *r, ZxValue a, ZxValue b) {
  return zx_truth(zx_binary(r, 6, a, b));
}

static int text_is(ZxValue item, const char *text) {
  return zx_mesh_text_is(item, text);
}

static int lower_hex(ZxValue item, double size) {
  return item.type == ZX_STRING && (double)item.heap->length == size &&
         zx_mesh_lower_hex(item, item.heap->length);
}

static int hex64(ZxValue item) {
  if (item.type != ZX_STRING) {
    zx_error("bytes.isHex requires a string");
  }
  return item.heap->length == 64 && zx_hex_valid(item.heap->text, 64);
}

static int namespace_valid(ZxValue item) {
  return zx_mesh_identifier(item, 1, 64);
}

static size_t length_of(ZxRuntime *r, ZxValue item) {
  return item.type == ZX_STRING ? item.heap->length
                                : (size_t)number(get(r, item, "length"));
}

static int line_text(ZxValue item, size_t limit) {
  if (item.type != ZX_STRING || !item.heap->length || item.heap->length > limit) {
    return 0;
  }
  for (size_t i = 0; i < item.heap->length; i++) {
    uint16_t c = item.heap->text[i];
    if (c < 33 || c >= 127) {
      return 0;
    }
  }
  return 1;
}

static int plain_text(ZxValue item) {
  if (item.type != ZX_STRING || !item.heap->length) {
    return 0;
  }
  for (size_t i = 0; i < item.heap->length; i++) {
    uint16_t c = item.heap->text[i];
    if (c < 33 || c >= 127 || c == '"' || c == '\\') {
      return 0;
    }
  }
  return 1;
}

static int compare_text(ZxValue left, ZxValue right) {
  size_t a = left.heap->length, b = right.heap->length;
  for (size_t i = 0; i < a && i < b; i++) {
    if (left.heap->text[i] != right.heap->text[i]) {
      return left.heap->text[i] < right.heap->text[i] ? -1 : 1;
    }
  }
  return a == b ? 0 : a < b ? -1 : 1;
}

static int space(uint16_t c) {
  return c == ' ' || c == '\n' || c == '\r' || c == '\t';
}

static double space_at(const ZxHeap *text, double at) {
  while (at >= 0 && at < (double)text->length && space(text->text[(size_t)at])) {
    at++;
  }
  return at;
}

static size_t string_end_at(const ZxHeap *text, size_t at) {
  for (size_t i = at + 1; i < text->length; i++) {
    if (text->text[i] == '\\') {
      i++;
    } else if (text->text[i] == '"') {
      return i + 1;
    }
  }
  return text->length;
}

static size_t value_end_at(const ZxHeap *text, size_t at) {
  size_t depth = 0;
  for (size_t i = at; i < text->length; i++) {
    uint16_t c = text->text[i];
    if (c == '"') {
      size_t end = string_end_at(text, i);
      if (!depth) {
        return end;
      }
      i = end - 1;
    } else if (c == '{' || c == '[') {
      depth++;
    } else if (c == '}' || c == ']') {
      if (!depth) {
        return i;
      }
      depth--;
      if (!depth) {
        return i + 1;
      }
    } else if (!depth && (c == ',' || space(c))) {
      return i;
    }
  }
  return text->length;
}

static ZxValue slice(ZxRuntime *r, const ZxHeap *text, size_t start, size_t end) {
  if (start > text->length) {
    start = text->length;
  }
  if (end > text->length) {
    end = text->length;
  }
  return zx_string(r, text->text + start, end > start ? end - start : 0);
}

static int object_fields(ZxRuntime *r, ZxValue json, double at,
                         const char *const *names, size_t count, ZxValue *values) {
  for (size_t i = 0; i < count; i++) {
    values[i] = zx_void();
  }
  const ZxHeap *text = json.heap;
  if (at < 0 || at >= (double)text->length || text->text[(size_t)at] != '{') {
    return 0;
  }
  size_t start = (size_t)at;
  ZxValue span = slice(r, text, start, value_end_at(text, start));
  ZxValue members =
      zx_call(r, zx_native(r, zx_utf8(r, "json.objectMembers")), &span, 1);
  if (members.type != ZX_ARRAY) {
    return 0;
  }
  for (size_t i = 0; i < members.heap->length; i++) {
    ZxValue member = members.heap->items[i], name = get(r, member, "name");
    size_t selected = count;
    for (size_t j = 0; j < count; j++) {
      if (text_is(name, names[j])) {
        selected = j;
      }
    }
    if (selected == count || values[selected].type != ZX_VOID) {
      return 0;
    }
    values[selected] = get(r, member, "text");
  }
  return 1;
}

static ZxValue array_spans(ZxRuntime *r, ZxValue item) {
  const ZxHeap *text = item.heap;
  if (text->length < 2 || text->text[0] != '[') {
    return zx_void();
  }
  ZxValue spans = zx_array(r, NULL, 0);
  size_t cursor = (size_t)space_at(text, 1);
  if (cursor < text->length && text->text[cursor] == ']') {
    return spans;
  }
  while (cursor < text->length) {
    size_t end = value_end_at(text, cursor);
    if (end <= cursor) {
      return zx_void();
    }
    ZxValue span = slice(r, text, cursor, end);
    zx_array_push(r, spans, span);
    cursor = (size_t)space_at(text, (double)end);
    if (cursor >= text->length) {
      return zx_void();
    }
    if (text->text[cursor] == ']') {
      return spans;
    }
    if (text->text[cursor] != ',') {
      return zx_void();
    }
    cursor = (size_t)space_at(text, (double)cursor + 1);
    if (cursor >= text->length || text->text[cursor] == ']' ||
        text->text[cursor] == '}') {
      return zx_void();
    }
  }
  return zx_void();
}

static ZxValue member_string(ZxRuntime *r, ZxValue item, double maximum) {
  if (item.type != ZX_STRING || !item.heap->length || item.heap->text[0] != '"' ||
      item.heap->length < 2) {
    return zx_void();
  }
  ZiranJsonHostResult decoded = ziran_json_host_read(r, item);
  ZxValue text = decoded.value;
  if (decoded.error || text.type != ZX_STRING || zx_mesh_byte_length(text) > maximum) {
    return zx_void();
  }
  for (size_t i = 0; i < text.heap->length; i++) {
    if (!text.heap->text[i]) {
      return zx_string(r, text.heap->text, i);
    }
  }
  return text;
}

static ZxValue member_integer(ZxValue item) {
  if (item.type != ZX_STRING || !item.heap->length) {
    return zx_void();
  }
  double result = 0;
  for (size_t i = 0; i < item.heap->length; i++) {
    double digit = (double)item.heap->text[i] - 48;
    if (digit < 0 || digit > 9 || result > (integer_limit - digit) / 10) {
      return zx_void();
    }
    result = result * 10 + digit;
  }
  return zx_number(result);
}

static ZxValue member_boolean(ZxValue item) {
  return text_is(item, "true")    ? zx_boolean(1)
         : text_is(item, "false") ? zx_boolean(0)
                                  : zx_void();
}

static int whole_json(ZxValue json) {
  if (json.type != ZX_STRING || !json.heap->length || json.heap->length > 1048576) {
    return 0;
  }
  size_t end = value_end_at(json.heap, 0);
  return end > 0 && space_at(json.heap, (double)end) == (double)json.heap->length;
}

static void quote(ZxRuntime *r, Text *out, ZxValue text) {
  ZxValue quoted = zx_mesh_json_write(r, text);
  const uint16_t *q = quoted.heap->text;
  size_t length = quoted.heap->length;
  for (size_t i = 0; i < length; i++) {
    uint16_t c = q[i];
    units(out, &c, 1);
    if (c != '\\' || i + 1 >= length) {
      continue;
    }
    i++;
    units(out, &q[i], 1);
    if (q[i] == 'u' && i + 2 < length && q[i + 1] == '0' && q[i + 2] == '0') {
      units(out, &q[i + 1], 2);
      for (size_t digit = i + 3; digit < i + 5 && digit < length; digit++) {
        uint16_t code = q[digit];
        code = code >= 'a' && code <= 'f' ? code - 32 : code;
        units(out, &code, 1);
      }
      i += 4;
    }
  }
}

static void text_field(ZxRuntime *r, Text *out, const char *name, ZxValue item) {
  ascii(out, "\"");
  ascii(out, name);
  ascii(out, "\":");
  quote(r, out, item);
}

static void number_field(ZxRuntime *r, Text *out, const char *name, ZxValue item) {
  ascii(out, "\"");
  ascii(out, name);
  ascii(out, "\":");
  value(r, out, item);
}

static void sha256_hex(ZxRuntime *r, ZxValue text, char out[65]) {
  size_t size;
  char *bytes = zx_to_utf8_bytes(r, text, &size);
  uint8_t digest[32];
  ZxCryptoBytes span = {(const uint8_t *)bytes, size};
  zx_crypto_digest(ZX_CRYPTO_SHA256, &span, 1, digest);
  free(bytes);
  zx_hex_encode(digest, out, 32);
  out[64] = 0;
}

static int visibility(ZxValue item) {
  return text_is(item, "private") || text_is(item, "shared") ||
         text_is(item, "friends") || text_is(item, "public");
}

static int grant_valid(ZxRuntime *r, ZxValue grant, ZxValue at) {
  double now = number(at);
  if (!same(r, get(r, grant, "version"), zx_number(1)) ||
      !lower_hex(get(r, grant, "account_id"), 64) ||
      !lower_hex(get(r, grant, "grant_id"), 32) ||
      !lower_hex(get(r, grant, "request_id"), 32) ||
      !namespace_valid(get(r, grant, "app_id")) ||
      !lower_hex(get(r, grant, "client_id"), 64) ||
      !lower_hex(get(r, grant, "node_id"), 64) ||
      !line_text(get(r, grant, "audience"), AUDIENCE_LIMIT) ||
      !lower_hex(get(r, grant, "signing_key"), MESH_MLDSA_PUBLIC_HEX) ||
      !lower_hex(get(r, grant, "encryption_key"), 2368) ||
      !lower_hex(get(r, grant, "nonce"), 32)) {
    return 0;
  }
  double issued = number(get(r, grant, "issued_at"));
  if (issued <= 0 || issued > now) {
    return 0;
  }
  double before = number(get(r, grant, "not_before"));
  if (before < issued || before > now) {
    return 0;
  }
  double expires = number(get(r, grant, "expires_at"));
  if (expires <= now || expires - issued > GRANT_LIFETIME) {
    return 0;
  }
  ZxValue scopes = get(r, grant, "scopes");
  double count = number(get(r, scopes, "length"));
  if (count < 1 || count > SCOPE_LIMIT) {
    return 0;
  }
  double bot = number(get(r, grant, "bot_id"));
  if (bot < 0) {
    return 0;
  }
  double telegram = number(get(r, grant, "telegram_id"));
  if (telegram < 0 || bot > integer_limit || telegram > telegram_id_limit ||
      (bot == 0) != (telegram == 0) ||
      (zx_truth(get(r, grant, "telegram_stars")) && bot == 0)) {
    return 0;
  }
  ZxValue previous = zx_utf8(r, "");
  for (size_t i = 0; i < (size_t)count; i++) {
    ZxValue scope = zx_get(r, scopes, zx_number((double)i));
    ZxValue name = get(r, scope, "collection");
    if (!zx_mesh_collection(name) || compare_text(name, previous) <= 0 ||
        (!zx_truth(get(r, scope, "read")) && !zx_truth(get(r, scope, "write"))) ||
        !visibility(get(r, scope, "visibility")) ||
        !zx_mesh_identifier(get(r, scope, "key_id"), 8, 128)) {
      return 0;
    }
    size_t envelope = length_of(r, get(r, scope, "key_envelope"));
    if (envelope < 1 || envelope > KEY_ENVELOPE_LIMIT) {
      return 0;
    }
    previous = name;
  }
  return 1;
}

static const char *const grant_lines[] = {
    "account_id", "grant_id",   "request_id",  "app_id",         "client_id",
    "node_id",    "audience",   "signing_key", "encryption_key", "issued_at",
    "not_before", "expires_at", "nonce",       "bot_id",         "telegram_id"};

static ZxValue grant_message(ZxRuntime *r, ZxValue grant) {
  if (!grant_valid(r, grant, get(r, grant, "not_before"))) {
    return zx_void();
  }
  Text out = {0};
  ascii(&out, "mesh-authorization-v1\n1\n");
  for (size_t i = 0; i < sizeof grant_lines / sizeof *grant_lines; i++) {
    value(r, &out, get(r, grant, grant_lines[i]));
    ascii(&out, "\n");
  }
  ZxValue scopes = get(r, grant, "scopes");
  size_t count = (size_t)number(get(r, scopes, "length"));
  value(r, &out, zx_number((double)count));
  ascii(&out, "\n");
  for (size_t i = 0; i < count; i++) {
    ZxValue scope = zx_get(r, scopes, zx_number((double)i));
    value(r, &out, get(r, scope, "collection"));
    ascii(&out, "\n");
    value(r, &out, get(r, scope, "visibility"));
    ascii(&out, zx_truth(get(r, scope, "read")) ? "\nread\n" : "\n\n");
    ascii(&out, zx_truth(get(r, scope, "write")) ? "write\n" : "\n");
    value(r, &out, get(r, scope, "key_id"));
    ascii(&out, "\n");
    char hash[65];
    sha256_hex(r, get(r, scope, "key_envelope"), hash);
    ascii(&out, hash);
    ascii(&out, "\n");
  }
  if (zx_truth(get(r, grant, "telegram_stars"))) {
    ascii(&out, "telegram-stars-purchases\n");
  }
  return finish(r, &out);
}

static ZxValue grant_body(ZxRuntime *r, ZxValue grant) {
  if (!grant_valid(r, grant, get(r, grant, "not_before")) ||
      !lower_hex(get(r, grant, "signature"), 4840)) {
    return zx_void();
  }
  static const char *const texts[] = {"account_id", "grant_id",    "request_id",
                                      "app_id",     "client_id",   "node_id",
                                      "audience",   "signing_key", "encryption_key"};
  Text out = {0};
  ascii(&out, "{\"version\":1");
  for (size_t i = 0; i < sizeof texts / sizeof *texts; i++) {
    ascii(&out, ",");
    text_field(r, &out, texts[i], get(r, grant, texts[i]));
  }
  ascii(&out, ",");
  number_field(r, &out, "issued_at", get(r, grant, "issued_at"));
  ascii(&out, ",");
  number_field(r, &out, "not_before", get(r, grant, "not_before"));
  ascii(&out, ",");
  number_field(r, &out, "expires_at", get(r, grant, "expires_at"));
  ascii(&out, ",");
  text_field(r, &out, "nonce", get(r, grant, "nonce"));
  ascii(&out, ",");
  number_field(r, &out, "bot_id", get(r, grant, "bot_id"));
  ascii(&out, ",");
  number_field(r, &out, "telegram_id", get(r, grant, "telegram_id"));
  ascii(&out, ",\"scopes\":[");
  ZxValue scopes = get(r, grant, "scopes");
  size_t count = (size_t)number(get(r, scopes, "length"));
  for (size_t i = 0; i < count; i++) {
    ZxValue scope = zx_get(r, scopes, zx_number((double)i));
    ascii(&out, i ? ",{" : "{");
    text_field(r, &out, "collection", get(r, scope, "collection"));
    ascii(&out, ",");
    text_field(r, &out, "visibility", get(r, scope, "visibility"));
    ascii(&out, zx_truth(get(r, scope, "read")) ? ",\"read\":true" : ",\"read\":false");
    ascii(&out,
          zx_truth(get(r, scope, "write")) ? ",\"write\":true," : ",\"write\":false,");
    text_field(r, &out, "key_id", get(r, scope, "key_id"));
    ascii(&out, ",");
    text_field(r, &out, "key_envelope", get(r, scope, "key_envelope"));
    ascii(&out, "}");
  }
  ascii(&out, "]");
  if (zx_truth(get(r, grant, "telegram_stars"))) {
    ascii(&out, ",\"telegram_stars\":true");
  }
  ascii(&out, ",");
  text_field(r, &out, "signature", get(r, grant, "signature"));
  ascii(&out, "}");
  return finish(r, &out);
}

static ZxValue read_grant(ZxRuntime *r, ZxValue json, ZxValue at) {
  static const char *const names[] = {
      "version",     "account_id", "grant_id",   "request_id",    "app_id",
      "client_id",   "node_id",    "audience",   "signing_key",   "encryption_key",
      "issued_at",   "not_before", "expires_at", "nonce",         "bot_id",
      "telegram_id", "scopes",     "signature",  "telegram_stars"};
  ZxValue fields[19];
  if (json.type != ZX_STRING ||
      !object_fields(r, json, space_at(json.heap, number(at)), names, 19, fields)) {
    return zx_void();
  }
  ZxValue version = member_integer(fields[0]);
  static const double limits[] = {
      0, 64, 32, 32, 64, 64, 64, AUDIENCE_LIMIT, MESH_MLDSA_PUBLIC_HEX, 2368};
  ZxValue strings[10];
  for (size_t i = 1; i < 10; i++) {
    strings[i] = member_string(r, fields[i], limits[i]);
  }
  ZxValue nonce = member_string(r, fields[13], 32),
          signature = member_string(r, fields[17], 4840);
  ZxValue issued = member_integer(fields[10]), before = member_integer(fields[11]),
          expires = member_integer(fields[12]), bot = member_integer(fields[14]),
          telegram = member_integer(fields[15]);
  ZxValue stars = member_boolean(fields[18]);
  if (fields[18].type != ZX_VOID && stars.type == ZX_VOID) {
    return zx_void();
  }
  if (version.type == ZX_VOID || version.number != 1 || nonce.type == ZX_VOID ||
      signature.type == ZX_VOID || issued.type == ZX_VOID || before.type == ZX_VOID ||
      expires.type == ZX_VOID || bot.type == ZX_VOID || telegram.type == ZX_VOID) {
    return zx_void();
  }
  for (size_t i = 1; i < 10; i++) {
    if (strings[i].type == ZX_VOID) {
      return zx_void();
    }
  }
  ZxValue spans =
      array_spans(r, fields[16].type == ZX_VOID ? zx_utf8(r, "") : fields[16]);
  if (spans.type == ZX_VOID || spans.heap->length < 1 ||
      spans.heap->length > SCOPE_LIMIT) {
    return zx_void();
  }
  static const char *const scope_names[] = {"collection", "visibility", "read",
                                            "write",      "key_id",     "key_envelope"};
  ZxValue scopes = zx_array(r, NULL, 0);
  for (size_t i = 0; i < spans.heap->length; i++) {
    ZxValue values[6];
    if (!object_fields(r, spans.heap->items[i], 0, scope_names, 6, values)) {
      return zx_void();
    }
    ZxValue scope[] = {member_string(r, values[0], 64),
                       member_string(r, values[1], 7),
                       member_boolean(values[2]),
                       member_boolean(values[3]),
                       member_string(r, values[4], 128),
                       member_string(r, values[5], KEY_ENVELOPE_LIMIT)};
    for (size_t j = 0; j < 6; j++) {
      if (scope[j].type == ZX_VOID) {
        return zx_void();
      }
    }
    ZxValue item = zx_mesh_object(r, scope_names, scope, 6);
    zx_array_push(r, scopes, item);
  }
  static const char *const keys[] = {
      "version",     "account_id",     "grant_id",   "request_id",  "app_id",
      "client_id",   "node_id",        "audience",   "signing_key", "encryption_key",
      "issued_at",   "not_before",     "expires_at", "nonce",       "bot_id",
      "telegram_id", "telegram_stars", "scopes",     "signature"};
  ZxValue values[] = {zx_number(1),
                      strings[1],
                      strings[2],
                      strings[3],
                      strings[4],
                      strings[5],
                      strings[6],
                      strings[7],
                      strings[8],
                      strings[9],
                      issued,
                      before,
                      expires,
                      nonce,
                      bot,
                      telegram,
                      zx_boolean(stars.type == ZX_BOOLEAN && stars.number),
                      scopes,
                      signature};
  return zx_mesh_object(r, keys, values, 19);
}

static ZxValue read_fields(ZxRuntime *r, ZxValue json, double at,
                           const char *const *names, const double *limits, size_t count,
                           int whole) {
  ZxValue fields[16];
  if (json.type != ZX_STRING || (whole && !whole_json(json)) ||
      !object_fields(r, json, whole ? 0 : space_at(json.heap, at), names, count,
                     fields)) {
    return zx_void();
  }
  ZxValue values[16];
  for (size_t i = 0; i < count; i++) {
    values[i] = limits[i] < 0 ? member_integer(fields[i])
                              : member_string(r, fields[i], limits[i]);
    if (values[i].type == ZX_VOID) {
      return zx_void();
    }
  }
  return zx_mesh_object(r, names, values, count);
}

static ZxValue read_challenge(ZxRuntime *r, ZxValue json) {
  static const char *const names[] = {"grant_id", "challenge", "node_id", "audience",
                                      "expires_at"};
  static const double limits[] = {32, 32, 64, AUDIENCE_LIMIT, -1};
  return read_fields(r, json, 0, names, limits, 5, 1);
}

static ZxValue read_credential(ZxRuntime *r, ZxValue json, ZxValue at) {
  static const char *const names[] = {"session_id", "grant_id", "challenge",
                                      "expires_at"};
  static const double limits[] = {32, 32, 32, -1};
  return json.type == ZX_STRING ? read_fields(r, json, number(at), names, limits, 4, 0)
                                : zx_void();
}

static ZxValue read_owner_rendezvous(ZxRuntime *r, ZxValue json) {
  static const char *const names[] = {
      "request_id",  "grant_id",       "account_id", "app_id",      "node_id",
      "audience",    "expires_at",     "bot_id",     "telegram_id", "client_id",
      "signing_key", "encryption_key", "challenge",  "status",      "scopes"};
  ZxValue fields[15];
  if (!whole_json(json) || !object_fields(r, json, 0, names, 15, fields)) {
    return zx_void();
  }
  static const double limits[] = {
      32,   32, 64, 64, 64, AUDIENCE_LIMIT, -1, -1, -1, 64, MESH_MLDSA_PUBLIC_HEX,
      2368, 32, 16};
  ZxValue values[15];
  for (size_t i = 0; i < 14; i++) {
    values[i] = limits[i] < 0 ? member_integer(fields[i])
                              : member_string(r, fields[i], limits[i]);
  }
  for (size_t i = 0; i < 14; i++) {
    if (values[i].type == ZX_VOID) {
      return zx_void();
    }
  }
  ZxValue spans =
      array_spans(r, fields[14].type == ZX_VOID ? zx_utf8(r, "") : fields[14]);
  if (spans.type == ZX_VOID || spans.heap->length < 1 ||
      spans.heap->length > SCOPE_LIMIT) {
    return zx_void();
  }
  static const char *const scope_names[] = {"collection", "read", "write"};
  ZxValue scopes = zx_array(r, NULL, 0);
  for (size_t i = 0; i < spans.heap->length; i++) {
    ZxValue items[3];
    if (!object_fields(r, spans.heap->items[i], 0, scope_names, 3, items)) {
      return zx_void();
    }
    ZxValue scope[] = {member_string(r, items[0], 64), member_boolean(items[1]),
                       member_boolean(items[2])};
    if (scope[0].type == ZX_VOID || scope[1].type == ZX_VOID ||
        scope[2].type == ZX_VOID) {
      return zx_void();
    }
    ZxValue item = zx_mesh_object(r, scope_names, scope, 3);
    zx_array_push(r, scopes, item);
  }
  if (!lower_hex(values[0], 32) || !lower_hex(values[2], 64) ||
      !namespace_valid(values[3]) || !lower_hex(values[4], 64) ||
      !lower_hex(values[12], 32) || !line_text(values[5], AUDIENCE_LIMIT)) {
    return zx_void();
  }
  values[14] = scopes;
  return zx_mesh_object(r, names, values, 15);
}

static ZxValue read_public_rendezvous(ZxRuntime *r, ZxValue json) {
  static const char *const names[] = {"request_id", "grant_id", "app_id",
                                      "node_id",    "audience", "expires_at",
                                      "challenge",  "status"};
  static const double limits[] = {32, 32, 64, 64, AUDIENCE_LIMIT, -1, 32, 16};
  ZxValue result = read_fields(r, json, 0, names, limits, 8, 1);
  if (result.type == ZX_VOID) {
    return result;
  }
  ZxValue grant = get(r, result, "grant_id");
  if (!lower_hex(get(r, result, "request_id"), 32) ||
      (grant.heap->length && !lower_hex(grant, 32)) ||
      !namespace_valid(get(r, result, "app_id")) ||
      !lower_hex(get(r, result, "node_id"), 64) ||
      !line_text(get(r, result, "audience"), AUDIENCE_LIMIT) ||
      !lower_hex(get(r, result, "challenge"), 32)) {
    return zx_void();
  }
  return result;
}

static int owner_route(ZxValue path) {
  if (text_is(path, "/api/v1/authorization/requests") ||
      text_is(path, "/api/v1/authorization/cancel") ||
      text_is(path, "/api/v1/authorization/revoke") ||
      text_is(path, "/api/v1/telegram/account/bind")) {
    return 1;
  }
  static const char prefix[] = "/api/v1/tokens/purchases/";
  static const char suffix[] = "/intents";
  const size_t start = sizeof prefix - 1, end = sizeof suffix - 1;
  if (path.type != ZX_STRING || path.heap->length < start + 1 + end ||
      path.heap->length > start + 32 + end) {
    return 0;
  }
  size_t stop = path.heap->length - end;
  for (size_t i = 0; i < start; i++) {
    if (path.heap->text[i] != (unsigned char)prefix[i]) {
      return 0;
    }
  }
  for (size_t i = start; i < stop; i++) {
    uint16_t c = path.heap->text[i];
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
      return 0;
    }
  }
  for (size_t i = 0; i < end; i++) {
    if (path.heap->text[stop + i] != (unsigned char)suffix[i]) {
      return 0;
    }
  }
  return 1;
}

/* A blob's own address takes GET, HEAD and PUT; its trash and restore take POST. */
static const char *blob_method(ZxValue verb) {
  static const char *const names[] = {"GET", "HEAD", "PUT", "POST"};
  for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
    if (text_is(verb, names[i])) {
      return names[i];
    }
  }
  return NULL;
}

static int blob_route(ZxRuntime *r, ZxValue path, int posting) {
  static const char prefix[] = "/api/v1/blobs/";
  size_t first = sizeof prefix - 1;
  if (path.type != ZX_STRING || path.heap->length < first + 66) {
    return 0;
  }
  for (size_t i = 0; i < first; i++) {
    if (path.heap->text[i] != (unsigned char)prefix[i]) {
      return 0;
    }
  }
  size_t slash = first;
  while (slash < path.heap->length && path.heap->text[slash] != '/') {
    slash++;
  }
  size_t end = slash + 65;
  if (end > path.heap->length || !namespace_valid(slice(r, path.heap, first, slash)) ||
      !lower_hex(slice(r, path.heap, slash + 1, end), 64)) {
    return 0;
  }
  ZxValue action = slice(r, path.heap, end, path.heap->length);
  return posting ? text_is(action, "/trash") || text_is(action, "/restore")
                 : end == path.heap->length;
}

static int transaction_valid(ZxRuntime *r, ZxValue tx) {
  return hex64(get(r, tx, "account_id")) && plain_text(get(r, tx, "app_id")) &&
         hex64(get(r, tx, "device_key_id")) && hex64(get(r, tx, "tx_id")) &&
         hex64(get(r, tx, "nonce")) && hex64(get(r, tx, "body_sha256_hex")) &&
         number(get(r, tx, "expires_at")) > 0;
}

static ZxValue request_message(ZxRuntime *r, ZxValue tx, ZxValue path,
                               const char *method) {
  if (!transaction_valid(r, tx)) {
    return zx_void();
  }
  Text out = {0};
  ascii(&out, "mesh-tx-v1\n6\n");
  static const char *const before[] = {"tx_id", "account_id", "app_id",
                                       "device_key_id"};
  for (size_t i = 0; i < 4; i++) {
    value(r, &out, get(r, tx, before[i]));
    ascii(&out, "\n");
  }
  ascii(&out, method);
  ascii(&out, "\n");
  value(r, &out, path);
  ascii(&out, "\n");
  static const char *const after[] = {"body_sha256_hex", "nonce", "expires_at"};
  for (size_t i = 0; i < 3; i++) {
    value(r, &out, get(r, tx, after[i]));
    ascii(&out, "\n");
  }
  return finish(r, &out);
}

static ZxValue owner_message(ZxRuntime *r, ZxValue tx, ZxValue path) {
  return owner_route(path) ? request_message(r, tx, path, "POST") : zx_void();
}

static ZxValue request_header(ZxRuntime *r, ZxValue tx, ZxValue path,
                              const char *method, ZxValue account, ZxValue device) {
  if (!transaction_valid(r, tx) || !lower_hex(account, 4840) ||
      !lower_hex(device, MESH_MLDSA_SIGNATURE_HEX)) {
    return zx_void();
  }
  Text out = {0};
  ascii(&out, "{\"protocol_version\":6,");
  text_field(r, &out, "tx_id", get(r, tx, "tx_id"));
  ascii(&out, ",");
  text_field(r, &out, "account_id", get(r, tx, "account_id"));
  ascii(&out, ",");
  text_field(r, &out, "app_id", get(r, tx, "app_id"));
  ascii(&out, ",");
  text_field(r, &out, "device_key_id", get(r, tx, "device_key_id"));
  ascii(&out, ",");
  text_field(r, &out, "method", zx_utf8(r, method));
  ascii(&out, ",");
  text_field(r, &out, "path", path);
  ascii(&out, ",");
  text_field(r, &out, "body_sha256", get(r, tx, "body_sha256_hex"));
  ascii(&out, ",");
  text_field(r, &out, "nonce", get(r, tx, "nonce"));
  ascii(&out, ",");
  number_field(r, &out, "expires_at", get(r, tx, "expires_at"));
  ascii(&out, ",\"signature_context\":\"mesh-tx-v1\",");
  text_field(r, &out, "signature", zx_mesh_signature_field(r, account));
  ascii(&out, ",");
  text_field(r, &out, "device_signature", zx_mesh_signature_field(r, device));
  ascii(&out, "}");
  return finish(r, &out);
}

static ZxValue owner_header(ZxRuntime *r, ZxValue tx, ZxValue path, ZxValue account,
                            ZxValue device) {
  return owner_route(path) ? request_header(r, tx, path, "POST", account, device)
                           : zx_void();
}

static double server_now(ZxRuntime *r, ZxValue session, double now) {
  double server = number(get(r, session, "serverTime"));
  if (server <= 0) {
    return now;
  }
  double login = number(get(r, session, "loginTime"));
  if (login <= 0 || now < login || now - login > SERVER_CLOCK_WINDOW) {
    return now;
  }
  return server + now - login;
}

static ZxValue nonce_value(ZxRuntime *r, ZxValue random) {
  ZxValue item = zx_call(r, random, NULL, 0);
  return item.type != ZX_VOID && hex64(item) ? item : zx_void();
}

static ZxValue code_result(ZxRuntime *r, int code) {
  const char *keys[] = {"ok", "code"};
  ZxValue values[] = {zx_boolean(0), zx_number(code)};
  return zx_mesh_object(r, keys, values, 2);
}

static ZxValue prepare_header(ZxRuntime *r, ZxValue options, int blob_read) {
  ZxValue path = get(r, options, "path"), body = get(r, options, "body");
  ZxValue device = get(r, options, "device");
  const char *method = blob_read ? blob_method(get(r, options, "method")) : "POST";
  if (blob_read && !method) {
    method = "GET";
  }
  if ((blob_read ? !blob_route(r, path, !strcmp(method, "POST"))
                 : !owner_route(path) || !length_of(r, body)) ||
      get(r, options, "sign").type == ZX_VOID ||
      get(r, device, "sign").type == ZX_VOID || !hex64(get(r, device, "keyId"))) {
    return code_result(r, 3);
  }
  ZxValue held[4] = {zx_void(), zx_void(), zx_void(), zx_void()};
  ZxRoots root = {r->roots, held, 4};
  r->roots = &root;
  ZxValue result = zx_void();
  ZxValue random = get(r, options, "random");
  held[0] = nonce_value(r, random);
  if (held[0].type == ZX_VOID) {
    goto done;
  }
  held[1] = nonce_value(r, get(r, options, "random"));
  if (held[1].type == ZX_VOID) {
    goto done;
  }
  char hash[65];
  sha256_hex(r, body, hash);
  ZxValue digest = zx_utf8(r, hash);
  if (blob_read) {
    if (!strcmp(method, "PUT")) {
      digest = get(r, options, "bodySha256");
    }
    if (!lower_hex(digest, 64)) {
      goto done;
    }
  }
  double effective =
      server_now(r, get(r, options, "session"), number(get(r, options, "now")));
  if (effective <= 0 || effective > server_clock_limit) {
    goto done;
  }
  const char *keys[] = {"account_id", "app_id",          "device_key_id", "tx_id",
                        "nonce",      "body_sha256_hex", "expires_at"};
  ZxValue values[] = {get(r, options, "accountId"),
                      get(r, options, "appId"),
                      get(r, device, "keyId"),
                      held[0],
                      held[1],
                      digest,
                      zx_number(effective + TRANSACTION_EXPIRY)};
  held[2] = zx_mesh_object(r, keys, values, 7);
  held[3] = blob_read ? request_message(r, held[2], path, method)
                      : owner_message(r, held[2], path);
  if (held[3].type == ZX_VOID || zx_mesh_byte_length(held[3]) >= OWNER_MESSAGE_MAX) {
    goto done;
  }
  ZxValue account = zx_call(r, get(r, options, "sign"), &held[3], 1);
  if (!lower_hex(account, 4840)) {
    goto done;
  }
  held[0] = account;
  ZxValue signer = get(r, get(r, options, "device"), "sign");
  ZxValue device_signature = zx_call(r, signer, &held[3], 1);
  if (!lower_hex(device_signature, MESH_MLDSA_SIGNATURE_HEX)) {
    goto done;
  }
  ZxValue header =
      blob_read ? request_header(r, held[2], path, method, held[0], device_signature)
                : owner_header(r, held[2], path, held[0], device_signature);
  if (header.type == ZX_VOID || zx_mesh_byte_length(header) >= OWNER_HEADER_MAX) {
    goto done;
  }
  const char *ready_keys[] = {"ok", "transaction", "header"};
  ZxValue ready[] = {zx_boolean(1), held[2], header};
  result = zx_mesh_object(r, ready_keys, ready, 3);
done:
  r->roots = root.parent;
  return result.type == ZX_VOID ? code_result(r, 5) : result;
}

static const char *const signed_keys[] = {
    "version",     "account_id",     "grant_id",   "request_id",  "app_id",
    "client_id",   "node_id",        "audience",   "signing_key", "encryption_key",
    "issued_at",   "not_before",     "expires_at", "nonce",       "bot_id",
    "telegram_id", "telegram_stars", "scopes",     "signature"};

static ZxValue prepare_approval(ZxRuntime *r, const ZxValue *a, size_t n) {
  ZxValue account = arg(a, n, 0), app = arg(a, n, 1), sign = arg(a, n, 2),
          grant = arg(a, n, 3);
  if (sign.type == ZX_VOID || !same(r, get(r, grant, "account_id"), account) ||
      !same(r, get(r, grant, "app_id"), app)) {
    return code_result(r, 3);
  }
  ZxValue message = grant_message(r, grant);
  if (message.type == ZX_VOID) {
    return code_result(r, 5);
  }
  ZxValue signature = zx_call(r, sign, &message, 1);
  if (!lower_hex(signature, 4840)) {
    return code_result(r, 5);
  }
  ZxValue values[19];
  for (size_t i = 0; i < 18; i++) {
    values[i] = get(r, grant, signed_keys[i]);
  }
  values[18] = signature;
  ZxValue body = grant_body(r, zx_mesh_object(r, signed_keys, values, 19));
  if (body.type == ZX_VOID) {
    return code_result(r, 3);
  }
  const char *keys[] = {"ok", "body"};
  ZxValue ready[] = {zx_boolean(1), body};
  return zx_mesh_object(r, keys, ready, 2);
}

static ZxValue state_get(ZxRuntime *r, ZxValue state, const char *name) {
  return get(r, state, name);
}

static void state_set(ZxRuntime *r, ZxValue state, const char *name, ZxValue item) {
  zx_set(r, state, zx_utf8(r, name), item);
}

static ZxValue fail(ZxRuntime *r, ZxValue state, int code, ZxValue reason) {
  state_set(r, state, "accountSign", zx_void());
  state_set(r, state, "deviceSign", zx_void());
  const char *keys[] = {"state", "code", "transport"};
  ZxValue values[] = {zx_utf8(r, "error"), zx_number(code), reason};
  ZxValue final = zx_mesh_object(r, keys, values, 3);
  state_set(r, state, "final", final);
  return final;
}

static ZxValue fail_code(ZxRuntime *r, ZxValue state, int code) {
  return fail(r, state, code, zx_utf8(r, ""));
}

static ZxValue transport_reason(ZxRuntime *r, ZxValue reply) {
  return text_is(get(r, reply, "state"), "error") ? get(r, reply, "error")
                                                  : zx_utf8(r, "protocol");
}

static void send(ZxRuntime *r, ZxValue state, ZxValue request) {
  /* Keep the request rooted while the pinned transport runs its callbacks. */
  ZxValue reply = zx_mesh_transport_call(r, state, "start", request);
  ZxValue id = get(r, reply, "id");
  if (text_is(get(r, reply, "state"), "started") && id.type == ZX_NUMBER &&
      id.number >= 1 && id.number <= 2147483647 && floor(id.number) == id.number) {
    state_set(r, state, "id", id);
  } else {
    fail(r, state, 6, transport_reason(r, reply));
  }
}

static ZxValue url(ZxRuntime *r, ZxValue state, ZxValue path) {
  ZxValue target = zx_binary(r, 0, state_get(r, state, "origin"), path);
  return target.heap->length <= URL_MAX ? target : zx_void();
}

static ZxValue header(ZxRuntime *r, const char *name, ZxValue item) {
  return zx_mesh_header(r, name, item);
}

static ZxValue bearer_headers(ZxRuntime *r, ZxValue state, ZxValue extra) {
  ZxValue headers = zx_array(r, NULL, 0);
  ZxValue items[6];
  size_t count = 0;
  items[count++] = header(r, "X-Mesh-User", state_get(r, state, "accountId"));
  items[count++] = header(r, "X-Mesh-Client", state_get(r, state, "clientId"));
  if (extra.type != ZX_VOID) {
    items[count++] = extra;
  }
  ZxValue token = get(r, state_get(r, state, "session"), "token");
  items[count++] =
      header(r, "Authorization", zx_binary(r, 0, zx_utf8(r, "Bearer "), token));
  items[count++] = header(r, "Accept", zx_utf8(r, "application/json"));
  items[count++] = header(r, "Content-Type", zx_utf8(r, "application/json"));
  for (size_t i = 0; i < count; i++) {
    zx_array_push(r, headers, items[i]);
  }
  return headers;
}

static ZxValue request_value(ZxRuntime *r, ZxValue target, ZxValue headers,
                             ZxValue body, double max_bytes) {
  const char *keys[] = {"url", "method", "headers", "body", "timeout", "maxBytes"};
  ZxValue values[] = {target, zx_utf8(r, "POST"),         headers,
                      body,   zx_number(REQUEST_TIMEOUT), zx_number(max_bytes)};
  return zx_mesh_object(r, keys, values, 6);
}

static void json_text(ZxRuntime *r, Text *out, const char *prefix, ZxValue item) {
  ascii(out, prefix);
  value(r, out, zx_mesh_json_write(r, item));
}

static void send_registration(ZxRuntime *r, ZxValue state) {
  ZxValue session = state_get(r, state, "session");
  ZxValue at = zx_call(r, state_get(r, state, "clock"), NULL, 0);
  if (!zx_mesh_session_valid(r, session, at)) {
    fail_code(r, state, 7);
    return;
  }
  ZxValue held[2] = {at, zx_void()};
  ZxRoots root = {r->roots, held, 2};
  r->roots = &root;
  held[1] = nonce_value(r, state_get(r, state, "random"));
  if (held[1].type == ZX_VOID) {
    fail_code(r, state, 5);
    goto done;
  }
  double effective = server_now(r, session, number(held[0]));
  if (effective <= 0 || effective > server_clock_limit) {
    fail_code(r, state, 5);
    goto done;
  }
  ZxValue expires = zx_number(effective + TRANSACTION_EXPIRY);
  Text out = {0};
  ascii(&out, "mesh-device-registration-v1\n");
  ZxValue lines[] = {state_get(r, state, "accountId"),
                     state_get(r, state, "appId"),
                     state_get(r, state, "deviceKeyId"),
                     state_get(r, state, "clientId"),
                     state_get(r, state, "devicePublicKey"),
                     held[1],
                     expires};
  for (size_t i = 0; i < 7; i++) {
    value(r, &out, lines[i]);
    ascii(&out, "\n");
  }
  ZxValue message = finish(r, &out);
  if (zx_mesh_byte_length(message) >= MESH_REGISTRATION_MESSAGE_MAX) {
    fail_code(r, state, 3);
    goto done;
  }
  ZxValue signer = state_get(r, state, "accountSign");
  ZxValue signature =
      signer.type != ZX_VOID ? zx_call(r, signer, &message, 1) : zx_void();
  if (!lower_hex(signature, 4840)) {
    fail_code(r, state, 5);
    goto done;
  }
  json_text(r, &out, "{\"app_id\":", state_get(r, state, "appId"));
  json_text(r, &out, ",\"device_key_id\":", state_get(r, state, "deviceKeyId"));
  json_text(r, &out, ",\"client_id\":", state_get(r, state, "clientId"));
  json_text(r, &out, ",\"public_key\":", state_get(r, state, "devicePublicKey"));
  json_text(r, &out, ",\"nonce\":", held[1]);
  ascii(&out, ",\"expires_at\":");
  value(r, &out, expires);
  json_text(r, &out, ",\"signature\":", signature);
  ascii(&out, "}");
  ZxValue request = finish(r, &out);
  if (zx_mesh_byte_length(request) >= MESH_REGISTRATION_BODY_MAX) {
    fail_code(r, state, 3);
    goto done;
  }
  ZxValue target = url(r, state, zx_utf8(r, registration_path));
  if (target.type == ZX_VOID) {
    fail_code(r, state, 1);
    goto done;
  }
  state_set(r, state, "stage", zx_utf8(r, "registration"));
  send(r, state,
       request_value(r, target, bearer_headers(r, state, zx_void()), request,
                     MESH_REGISTRATION_REPLY_MAX));
done:
  r->roots = root.parent;
}

static void send_request(ZxRuntime *r, ZxValue state) {
  ZxValue account = state_get(r, state, "accountSign"),
          device = state_get(r, state, "deviceSign");
  if (account.type == ZX_VOID || device.type == ZX_VOID) {
    fail_code(r, state, 5);
    return;
  }
  const char *device_keys[] = {"keyId", "publicKey", "sign"};
  ZxValue device_values[] = {state_get(r, state, "deviceKeyId"),
                             state_get(r, state, "devicePublicKey"), device};
  ZxValue held = zx_mesh_object(r, device_keys, device_values, 3);
  ZxRoots root = {r->roots, &held, 1};
  r->roots = &root;
  ZxValue now = zx_call(r, state_get(r, state, "clock"), NULL, 0);
  const char *keys[] = {"session", "accountId", "appId", "device", "sign",
                        "now",     "random",    "path",  "body"};
  ZxValue values[] = {
      state_get(r, state, "session"),     state_get(r, state, "accountId"),
      state_get(r, state, "appId"),       held,
      state_get(r, state, "accountSign"), now,
      state_get(r, state, "random"),      state_get(r, state, "path"),
      state_get(r, state, "body")};
  held = zx_mesh_object(r, keys, values, 9);
  zx_set(r, held, zx_utf8(r, "method"), state_get(r, state, "method"));
  zx_set(r, held, zx_utf8(r, "bodySha256"), state_get(r, state, "bodySha256"));
  int blob_read = zx_truth(state_get(r, state, "blobRead"));
  held = prepare_header(r, held, blob_read);
  ZxValue prepared = held;
  if (!zx_truth(get(r, prepared, "ok"))) {
    fail_code(r, state, (int)get(r, prepared, "code").number);
    goto done;
  }
  ZxValue target = url(r, state, state_get(r, state, "path"));
  if (target.type == ZX_VOID) {
    fail_code(r, state, 1);
    goto done;
  }
  if (blob_read) {
    ZxValue headers = zx_array(r, NULL, 0);
    ZxValue token = get(r, state_get(r, state, "session"), "token");
    ZxValue items[] = {
        header(r, "X-Mesh-User", state_get(r, state, "accountId")),
        header(r, "X-Mesh-Client", state_get(r, state, "clientId")),
        header(r, "Authorization", zx_binary(r, 0, zx_utf8(r, "Bearer "), token)),
        header(r, "Accept", zx_utf8(r, "application/octet-stream")),
        header(r, "X-Daochi-Tx", get(r, prepared, "header"))};
    for (size_t i = 0; i < sizeof items / sizeof *items; i++) {
      zx_array_push(r, headers, items[i]);
    }
    const char *scope_keys[] = {"origin", "accountId", "appId"};
    ZxValue scope_values[] = {state_get(r, state, "origin"),
                              state_get(r, state, "accountId"),
                              state_get(r, state, "appId")};
    const char *ready_keys[] = {"state", "scope", "url", "headers"};
    ZxValue ready_values[] = {zx_utf8(r, "ready"),
                              zx_mesh_object(r, scope_keys, scope_values, 3), target,
                              headers};
    state_set(r, state, "final", zx_mesh_object(r, ready_keys, ready_values, 4));
    state_set(r, state, "accountSign", zx_void());
    state_set(r, state, "deviceSign", zx_void());
    goto done;
  }
  state_set(r, state, "stage", zx_utf8(r, "request"));
  ZxValue extra = header(r, "X-Mesh-Tx", get(r, prepared, "header"));
  send(r, state,
       request_value(r, target, bearer_headers(r, state, extra),
                     state_get(r, state, "body"),
                     state_get(r, state, "replyMax").number));
done:
  r->roots = root.parent;
}

static ZxValue pending(ZxRuntime *r, const char *stage) {
  const char *keys[] = {"state", "stage"};
  ZxValue values[] = {zx_utf8(r, "pending"), zx_utf8(r, stage)};
  return zx_mesh_object(r, keys, values, 2);
}

static int status_code(ZxRuntime *r, ZxValue reply) {
  return text_is(get(r, reply, "status"), "") ? 0 : 1;
}

static ZxValue poll_owner(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)a;
  (void)n;
  ZxValue state = self.heap->items[0], final = state_get(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue transport = state_get(r, state, "transport");
  ZxValue id = state_get(r, state, "id");
  ZxValue reply = zx_call(r, get(r, transport, "poll"), &id, 1);
  ZxValue phase = get(r, reply, "state");
  ZxValue stage = state_get(r, state, "stage");
  if (text_is(phase, "pending")) {
    return pending(r, text_is(stage, "registration") ? "registration" : "request");
  }
  state_set(r, state, "id", zx_number(0));
  if (!text_is(phase, "done")) {
    return fail(r, state, 6, transport_reason(r, reply));
  }
  double status = number(get(r, reply, "status"));
  if (text_is(stage, "registration")) {
    if (status < 200 || status >= 300) {
      return fail_code(r, state, status == 401 ? 7 : 6);
    }
    send_request(r, state);
    final = state_get(r, state, "final");
    return final.type != ZX_VOID ? final : pending(r, "request");
  }
  if (status >= 200 && status < 300) {
    state_set(r, state, "accountSign", zx_void());
    state_set(r, state, "deviceSign", zx_void());
    const char *scope_keys[] = {"origin", "accountId", "appId"};
    ZxValue scope_values[] = {state_get(r, state, "origin"),
                              state_get(r, state, "accountId"),
                              state_get(r, state, "appId")};
    const char *keys[] = {"state", "scope", "status", "body"};
    ZxValue values[] = {zx_utf8(r, "ready"),
                        zx_mesh_object(r, scope_keys, scope_values, 3),
                        zx_number(status), get(r, reply, "body")};
    final = zx_mesh_object(r, keys, values, 4);
    state_set(r, state, "final", final);
    return final;
  }
  return fail_code(r, state, status == 401 ? 7 : 6);
}

static ZxValue cancel_owner(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)a;
  (void)n;
  ZxValue state = self.heap->items[0], final = state_get(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue id = state_get(r, state, "id");
  if (zx_truth(id)) {
    zx_call(r, get(r, state_get(r, state, "transport"), "cancel"), &id, 1);
  }
  state_set(r, state, "id", zx_number(0));
  state_set(r, state, "accountSign", zx_void());
  state_set(r, state, "deviceSign", zx_void());
  const char *keys[] = {"state"};
  ZxValue values[] = {zx_utf8(r, "cancelled")};
  final = zx_mesh_object(r, keys, values, 1);
  state_set(r, state, "final", final);
  return final;
}

static ZxValue start_owner_mode(ZxRuntime *r, const ZxValue *a, size_t n,
                                int blob_read) {
  ZxValue options = arg(a, n, 0), transport = arg(a, n, 1);
  ZxValue max_bytes = get(r, options, "maxBytes");
  ZxValue account = get(r, options, "account"), device = get(r, options, "device");
  ZxValue bound = get(r, options, "session"), live = get(r, bound, "value");
  static const char *const session_keys[] = {"token",      "alias",        "aliasKnown",
                                             "picture",    "pictureKnown", "expiresIn",
                                             "serverTime", "loginTime",    "expiresAt"};
  ZxValue session_values[9];
  for (size_t i = 0; i < 9; i++) {
    session_values[i] = get(r, live, session_keys[i]);
  }
  const char *keys[] = {"origin",      "appId",           "body",
                        "path",        "random",          "clock",
                        "replyMax",    "accountId",       "clientId",
                        "deviceKeyId", "devicePublicKey", "session",
                        "accountSign", "deviceSign",      "stage",
                        "id",          "transport",       "blobRead"};
  ZxValue values[] = {zx_mesh_node_origin(r, get(r, options, "origin")),
                      get(r, options, "appId"),
                      blob_read ? zx_utf8(r, "") : get(r, options, "body"),
                      get(r, options, "path"),
                      get(r, options, "random"),
                      get(r, options, "now"),
                      max_bytes.type == ZX_VOID ? zx_number(OWNER_REPLY_MAX)
                                                : max_bytes,
                      get(r, account, "accountId"),
                      get(r, account, "clientId"),
                      get(r, device, "keyId"),
                      get(r, device, "publicKey"),
                      zx_mesh_object(r, session_keys, session_values, 9),
                      get(r, options, "sign"),
                      get(r, device, "sign"),
                      zx_utf8(r, "registration"),
                      zx_number(0),
                      transport,
                      zx_boolean(blob_read)};
  ZxValue state = zx_mesh_object(r, keys, values, sizeof values / sizeof *values);
  ZxRoots root = {r->roots, &state, 1};
  r->roots = &root;
  ZxValue method = blob_read == 1 ? zx_utf8(r, "GET") : get(r, options, "method");
  state_set(r, state, "method", method);
  state_set(r, state, "bodySha256", get(r, options, "bodySha256"));
  ZxValue now = zx_call(r, state_get(r, state, "clock"), NULL, 0);
  ZxValue origin = state_get(r, state, "origin"), body = state_get(r, state, "body");
  ZxValue reply_max = state_get(r, state, "replyMax");
  ZxValue scope = get(r, options, "session");
  if (!zx_truth(origin)) {
    fail_code(r, state, 1);
  } else if (!hex64(state_get(r, state, "accountId"))) {
    fail_code(r, state, 2);
  } else if (blob_read && (!blob_method(method) ||
                           (text_is(method, "PUT") &&
                            !lower_hex(get(r, options, "bodySha256"), 64)))) {
    fail_code(r, state, 3);
  } else if ((blob_read
                  ? !blob_route(r, get(r, options, "path"), text_is(method, "POST"))
                  : !owner_route(get(r, options, "path")) || !length_of(r, body)) ||
             !plain_text(state_get(r, state, "clientId")) ||
             !plain_text(state_get(r, state, "appId")) ||
             !hex64(state_get(r, state, "deviceKeyId")) ||
             !zx_mesh_hex(state_get(r, state, "devicePublicKey"),
                          MESH_MLDSA_PUBLIC_HEX)) {
    fail_code(r, state, 3);
  } else if (!same(r, get(r, scope, "origin"), origin) ||
             !same(r, get(r, scope, "accountId"), state_get(r, state, "accountId")) ||
             !same(r, get(r, scope, "clientId"), state_get(r, state, "clientId"))) {
    fail_code(r, state, 2);
  } else if (!zx_mesh_session_valid(r, state_get(r, state, "session"), now)) {
    fail_code(r, state, 7);
  } else if (floor(number(reply_max)) != reply_max.number || reply_max.number < 1 ||
             reply_max.number > OWNER_REPLY_MAX) {
    fail_code(r, state, 3);
  } else {
    send_registration(r, state);
  }
  r->roots = root.parent;
  const char *methods[] = {"poll", "cancel"};
  ZxValue functions[] = {zx_native_closure(r, poll_owner, &state, 1),
                         zx_native_closure(r, cancel_owner, &state, 1)};
  return zx_mesh_object(r, methods, functions, 2);
}

static ZxValue start_owner(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return start_owner_mode(r, a, n, 0);
}

ZxValue zx_mesh_start_blob_authorization(ZxRuntime *r, ZxValue options,
                                         ZxValue transport) {
  ZxValue a[] = {options, transport};
  int reading = get(r, options, "method").type == ZX_VOID;
  return start_owner_mode(r, a, 2, reading ? 1 : 2);
}

static ZxValue start_blob_read(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return start_owner_mode(r, a, n, 1);
}

static ZxValue start_blob(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return start_owner_mode(r, a, n, 2);
}

static ZxValue native_grant_valid(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                  size_t n) {
  (void)self;
  return zx_boolean(grant_valid(r, arg(a, n, 0), arg(a, n, 1)));
}

static ZxValue native_grant_message(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                    size_t n) {
  (void)self;
  return grant_message(r, arg(a, n, 0));
}

static ZxValue native_grant_body(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                 size_t n) {
  (void)self;
  return grant_body(r, arg(a, n, 0));
}

static ZxValue native_read_grant(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                 size_t n) {
  (void)self;
  return read_grant(r, arg(a, n, 0), arg(a, n, 1));
}

static ZxValue native_verify_grant(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                   size_t n) {
  (void)self;
  ZxValue grant = arg(a, n, 0), owner = arg(a, n, 1), now = arg(a, n, 2),
          verify = arg(a, n, 3);
  if (!grant_valid(r, grant, now) || !lower_hex(owner, 2624) ||
      !lower_hex(get(r, grant, "signature"), 4840)) {
    return zx_boolean(0);
  }
  ZxValue message = grant_message(r, grant);
  if (message.type == ZX_VOID) {
    return zx_boolean(0);
  }
  uint8_t *key = malloc(1312), digest[32];
  if (!key) {
    zx_error("out of memory");
  }
  zx_hex_decode(owner.heap->text, key, 1312);
  ZxCryptoBytes span = {key, 1312};
  zx_crypto_digest(ZX_CRYPTO_SHA256, &span, 1, digest);
  free(key);
  char identity[65];
  zx_hex_encode(digest, identity, 32);
  identity[64] = 0;
  if (!text_is(get(r, grant, "account_id"), identity)) {
    return zx_boolean(0);
  }
  ZxValue input[] = {owner, message, get(r, grant, "signature")};
  ZxValue checked = zx_call(r, verify, input, 3);
  ZxValue ok = get(r, checked, "ok");
  return zx_truth(ok) ? get(r, checked, "valid") : ok;
}

static ZxValue native_authorization_request(ZxRuntime *r, ZxValue self,
                                            const ZxValue *a, size_t n) {
  (void)self;
  ZxValue app = arg(a, n, 0), telegram = arg(a, n, 1), scopes = arg(a, n, 2);
  if (!namespace_valid(app)) {
    return zx_void();
  }
  double count = number(get(r, scopes, "length"));
  if (count < 1 || count > SCOPE_LIMIT) {
    return zx_void();
  }
  Text out = {0};
  ascii(&out, "{");
  text_field(r, &out, "app_id", app);
  ascii(&out, zx_truth(telegram) ? ",\"telegram\":true,\"scopes\":["
                                 : ",\"telegram\":false,\"scopes\":[");
  ZxValue previous = zx_utf8(r, "");
  for (size_t i = 0; i < (size_t)count; i++) {
    ZxValue scope = zx_get(r, scopes, zx_number((double)i));
    ZxValue name = get(r, scope, "collection");
    int read = zx_truth(get(r, scope, "read")),
        write = zx_truth(get(r, scope, "write"));
    if (!zx_mesh_collection(name) || compare_text(name, previous) <= 0 ||
        (!read && !write)) {
      free(out.text);
      return zx_void();
    }
    ascii(&out, i ? ",{" : "{");
    text_field(r, &out, "collection", name);
    ascii(&out, read ? ",\"read\":true" : ",\"read\":false");
    ascii(&out, write ? ",\"write\":true}" : ",\"write\":false}");
    previous = name;
  }
  ascii(&out, "]}");
  return finish(r, &out);
}

static ZxValue native_id_body(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  ZxValue name = arg(a, n, 0), id = arg(a, n, 1), app = arg(a, n, 2);
  int app_empty = app.type == ZX_STRING && !app.heap->length;
  if ((!text_is(name, "request_id") && !text_is(name, "grant_id")) ||
      !lower_hex(id, 32) || (!app_empty && !namespace_valid(app))) {
    return zx_void();
  }
  Text out = {0};
  ascii(&out, "{");
  char *label = zx_to_utf8(r, name);
  text_field(r, &out, label, id);
  free(label);
  if (!app_empty) {
    ascii(&out, ",");
    text_field(r, &out, "app_id", app);
  }
  ascii(&out, "}");
  return finish(r, &out);
}

static ZxValue native_read_challenge(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                     size_t n) {
  (void)self;
  return read_challenge(r, arg(a, n, 0));
}

static ZxValue native_read_credential(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                      size_t n) {
  (void)self;
  return read_credential(r, arg(a, n, 0), arg(a, n, 1));
}

static ZxValue native_read_owner(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                 size_t n) {
  (void)self;
  return read_owner_rendezvous(r, arg(a, n, 0));
}

static ZxValue native_claim_message(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                    size_t n) {
  (void)self;
  ZxValue pending_value = arg(a, n, 0), client = arg(a, n, 1), signing = arg(a, n, 2),
          encryption = arg(a, n, 3), digest = arg(a, n, 4);
  int digest_empty = digest.type == ZX_STRING && !digest.heap->length;
  if (!lower_hex(client, 64) || !lower_hex(signing, MESH_MLDSA_PUBLIC_HEX) ||
      !lower_hex(encryption, 2368) || (!digest_empty && !lower_hex(digest, 64)) ||
      !lower_hex(get(r, pending_value, "request_id"), 32) ||
      !namespace_valid(get(r, pending_value, "app_id")) ||
      !lower_hex(get(r, pending_value, "node_id"), 64) ||
      !line_text(get(r, pending_value, "audience"), AUDIENCE_LIMIT) ||
      !lower_hex(get(r, pending_value, "challenge"), 32) ||
      number(get(r, pending_value, "expires_at")) <= 0) {
    return zx_void();
  }
  Text out = {0};
  ascii(&out, "mesh-rendezvous-claim-v1\n");
  static const char *const fields[] = {"request_id", "app_id",    "node_id",
                                       "audience",   "challenge", "expires_at"};
  for (size_t i = 0; i < 6; i++) {
    value(r, &out, get(r, pending_value, fields[i]));
    ascii(&out, "\n");
  }
  ZxValue rest[] = {client, signing, encryption, digest};
  for (size_t i = 0; i < 4; i++) {
    value(r, &out, rest[i]);
    ascii(&out, "\n");
  }
  return finish(r, &out);
}

static ZxValue native_claim_body(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                 size_t n) {
  (void)self;
  ZxValue request = arg(a, n, 0), client = arg(a, n, 1), signing = arg(a, n, 2),
          encryption = arg(a, n, 3), init = arg(a, n, 4), proof = arg(a, n, 5);
  if (!lower_hex(request, 32) || !lower_hex(client, 64) ||
      !lower_hex(signing, MESH_MLDSA_PUBLIC_HEX) || !lower_hex(encryption, 2368) ||
      !lower_hex(proof, MESH_MLDSA_SIGNATURE_HEX) ||
      zx_mesh_byte_length(init) > INIT_DATA_LIMIT) {
    return zx_void();
  }
  Text out = {0};
  ascii(&out, "{");
  text_field(r, &out, "request_id", request);
  ascii(&out, ",");
  text_field(r, &out, "client_id", client);
  ascii(&out, ",");
  text_field(r, &out, "signing_key", signing);
  ascii(&out, ",");
  text_field(r, &out, "encryption_key", encryption);
  ascii(&out, ",");
  text_field(r, &out, "init_data", init);
  ascii(&out, ",");
  text_field(r, &out, "proof", proof);
  ascii(&out, "}");
  return finish(r, &out);
}

static ZxValue native_read_public(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                  size_t n) {
  (void)self;
  return read_public_rendezvous(r, arg(a, n, 0));
}

static ZxValue native_owner_route(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                  size_t n) {
  (void)r;
  (void)self;
  return zx_boolean(owner_route(arg(a, n, 0)));
}

static ZxValue native_transaction_valid(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                        size_t n) {
  (void)self;
  return zx_boolean(transaction_valid(r, arg(a, n, 0)));
}

static ZxValue native_owner_message(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                    size_t n) {
  (void)self;
  return owner_message(r, arg(a, n, 0), arg(a, n, 1));
}

static ZxValue native_owner_header(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                   size_t n) {
  (void)self;
  return owner_header(r, arg(a, n, 0), arg(a, n, 1), arg(a, n, 2), arg(a, n, 3));
}

static ZxValue native_server_now(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                 size_t n) {
  (void)self;
  return zx_number(server_now(r, arg(a, n, 0), number(arg(a, n, 1))));
}

static ZxValue native_whole_json(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                 size_t n) {
  (void)r;
  (void)self;
  return zx_boolean(whole_json(arg(a, n, 0)));
}

static ZxValue native_prepare_header(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                     size_t n) {
  (void)self;
  return prepare_header(r, arg(a, n, 0), 0);
}

static ZxValue native_prepare_approval(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                       size_t n) {
  (void)self;
  return prepare_approval(r, a, n);
}

void zx_mesh_register_authorization(ZxRuntime *r) {
  zx_register_native(r, "mesh.grantValid", native_grant_valid);
  zx_register_native(r, "mesh.buildGrantMessage", native_grant_message);
  zx_register_native(r, "mesh.buildGrantBody", native_grant_body);
  zx_register_native(r, "mesh.readGrantAt", native_read_grant);
  zx_register_native(r, "mesh.verifyGrantSignature", native_verify_grant);
  zx_register_native(r, "mesh.buildAuthorizationRequest", native_authorization_request);
  zx_register_native(r, "mesh.buildIdBody", native_id_body);
  zx_register_native(r, "mesh.readChallenge", native_read_challenge);
  zx_register_native(r, "mesh.readCredentialAt", native_read_credential);
  zx_register_native(r, "mesh.readOwnerRendezvous", native_read_owner);
  zx_register_native(r, "mesh.buildClaimMessage", native_claim_message);
  zx_register_native(r, "mesh.buildClaimBody", native_claim_body);
  zx_register_native(r, "mesh.readPublicRendezvous", native_read_public);
  zx_register_native(r, "mesh.ownerAuthorizationRoute", native_owner_route);
  zx_register_native(r, "mesh.transactionValid", native_transaction_valid);
  zx_register_native(r, "mesh.buildOwnerMessage", native_owner_message);
  zx_register_native(r, "mesh.buildOwnerHeader", native_owner_header);
  zx_register_native(r, "mesh.serverNow", native_server_now);
  zx_register_native(r, "mesh.wholeJson", native_whole_json);
  zx_register_native(r, "mesh.prepareOwnerAuthorizationHeader", native_prepare_header);
  zx_register_native(r, "mesh.prepareGrantApproval", native_prepare_approval);
  zx_register_native(r, "mesh.startOwnerAuthorization", start_owner);
  zx_register_native(r, "mesh.startBlobReadAuthorization", start_blob_read);
  zx_register_native(r, "mesh.startBlobAuthorization", start_blob);
}
