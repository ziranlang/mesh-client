#include "wire.h"
#include "ziran_json.h"
#include "zx/heap.h"

#include <stdio.h>
#include <stdlib.h>

/* The released sync contract keeps original UTF-16 JSON spans. Field names
 * match literally and the first occurrence wins, including in saved cursors
 * whose terminating bytes were never verified by the standalone parser. */
enum {
  CURSOR_MAX = 8191,
  CURSOR_FIELD_MAX = 1023,
  PAGE_SLACK = 16384,
  DEPTH_MAX = 64,
  DEFAULT_RECORD_LIMIT = 64,
  MAX_RECORD_LIMIT = 200,
  MAX_REPLY_BYTES = 5242880
};

typedef struct {
  const uint16_t *text;
  size_t length;
} Span;

typedef struct {
  double version;
  ZxValue collection, id;
} Cursor;

static const ZxHeap empty = {0};

static const ZxHeap *text(ZxValue value) {
  return value.type == ZX_STRING ? value.heap : &empty;
}

static uint16_t unit(const ZxHeap *json, size_t at) {
  return at < json->length ? json->text[at] : 0;
}

static int span_end(const ZxHeap *json, size_t at, size_t *end) {
  return zx_json_span_end(json, at, end, DEPTH_MAX, 1);
}

static int complete(const ZxHeap *json) {
  size_t end;
  return span_end(json, 0, &end) && zx_json_skip_space(json, end) == json->length;
}

static size_t field_at(const ZxHeap *json, size_t at, const char *name) {
  at = zx_json_skip_space(json, at);
  if (unit(json, at) != '{') {
    return SIZE_MAX;
  }
  at = zx_json_skip_space(json, at + 1);
  const size_t length = strlen(name);
  while (unit(json, at) == '"') {
    size_t end;
    if (!span_end(json, at, &end)) {
      return SIZE_MAX;
    }
    const int matches =
        end - at - 2 == length && zx_mesh_match(json->text + at + 1, length, name);
    at = zx_json_skip_space(json, end);
    if (unit(json, at) != ':') {
      return SIZE_MAX;
    }
    at = zx_json_skip_space(json, at + 1);
    if (matches) {
      return at;
    }
    if (!span_end(json, at, &end)) {
      return SIZE_MAX;
    }
    at = zx_json_skip_space(json, end);
    if (unit(json, at) != ',') {
      return SIZE_MAX;
    }
    at = zx_json_skip_space(json, at + 1);
  }
  return SIZE_MAX;
}

static Span raw_field(const ZxHeap *json, const char *name) {
  size_t at = field_at(json, 0, name), end;
  return span_end(json, at, &end) ? (Span){json->text + at, end - at} : (Span){0};
}

static int span_is(Span span, const char *literal) {
  return span.length == strlen(literal) &&
         zx_mesh_match(span.text, span.length, literal);
}

static int version_at(const ZxHeap *json, const char *name, double *version) {
  size_t end;
  return zx_json_number_at(json, field_at(json, 0, name), version, &end) &&
         *version >= 0 && *version <= 9007199254740991.0 && floor(*version) == *version;
}

static int high_surrogate(unsigned unit) {
  return unit >= 0xd800 && unit <= 0xdbff;
}

static int low_surrogate(unsigned unit) {
  return unit >= 0xdc00 && unit <= 0xdfff;
}

static size_t utf8_size(const uint16_t *units, size_t length) {
  size_t bytes = 0;
  for (size_t i = 0; i < length; i++) {
    unsigned code = units[i];
    if (high_surrogate(code) && i + 1 < length && low_surrogate(units[i + 1])) {
      bytes += 4;
      i++;
    } else {
      bytes += code < 0x80 ? 1 : code < 0x800 ? 2 : 3;
    }
  }
  return bytes;
}

static unsigned hex4(const uint16_t *units) {
  unsigned value = 0;
  for (size_t i = 0; i < 4; i++) {
    uint16_t code = zx_mesh_lower(units[i]);
    value = 16 * value + (code <= '9' ? code - '0' : code - 'a' + 10);
  }
  return value;
}

static ZxValue cursor_field(ZxRuntime *r, const ZxHeap *json, const char *name) {
  size_t at = field_at(json, 0, name), end;
  if (unit(json, at) != '"' || !span_end(json, at, &end)) {
    return zx_void();
  }
  uint16_t decoded[CURSOR_FIELD_MAX];
  size_t count = 0;
  for (size_t i = at + 1; i < end - 1; i++) {
    if (count == CURSOR_FIELD_MAX) {
      return zx_void();
    }
    unsigned code = json->text[i];
    if (code == '\\') {
      code = json->text[++i];
      switch (code) {
      case 'u':
        code = hex4(json->text + i + 1);
        i += 4;
        if (high_surrogate(code) && end - i > 6 && json->text[i + 1] == '\\' &&
            json->text[i + 2] == 'u') {
          unsigned low = hex4(json->text + i + 3);
          if (low_surrogate(low)) {
            code = 0x10000 + (code - 0xd800) * 1024 + low - 0xdc00;
            i += 6;
          }
        }
        if (high_surrogate(code) || low_surrogate(code)) {
          code = 0xfffd;
        }
        break;
      case 'b':
        code = 8;
        break;
      case 'f':
        code = 12;
        break;
      case 'n':
        code = 10;
        break;
      case 'r':
        code = 13;
        break;
      case 't':
        code = 9;
        break;
      }
    }
    /* Retain the released String.fromCharCode conversion for escaped pairs. */
    decoded[count++] = (uint16_t)code;
  }
  return count && utf8_size(decoded, count) <= CURSOR_FIELD_MAX
             ? zx_string(r, decoded, count)
             : zx_void();
}

static int parse_cursor(ZxRuntime *r, const ZxHeap *json, Cursor *cursor) {
  if (unit(json, 0) != '{' || !version_at(json, "version", &cursor->version)) {
    return 0;
  }
  cursor->collection = cursor_field(r, json, "collection");
  cursor->id = cursor_field(r, json, "id");
  return cursor->collection.type != ZX_VOID && cursor->id.type != ZX_VOID;
}

static int compare_text(ZxRuntime *r, ZxValue a, ZxValue b) {
  size_t alen, blen;
  char *left = zx_to_utf8_bytes(r, a, &alen), *right = zx_to_utf8_bytes(r, b, &blen);
  int order = memcmp(left, right, alen < blen ? alen : blen);
  free(left);
  free(right);
  return order ? order : (alen > blen) - (alen < blen);
}

static int cursor_after(ZxRuntime *r, Cursor next, Cursor previous) {
  if (next.version != previous.version) {
    return next.version > previous.version;
  }
  int order = compare_text(r, next.collection, previous.collection);
  return order ? order > 0 : compare_text(r, next.id, previous.id) > 0;
}

static void set(ZxRuntime *r, ZxValue target, const char *name, ZxValue value) {
  zx_set(r, target, zx_utf8(r, name), value);
}

static ZxValue page_state(ZxRuntime *r, ZxValue enabled, ZxValue pending,
                          ZxValue cursor) {
  const char *keys[] = {"enabled", "pending", "cursor"};
  ZxValue values[] = {enabled, pending, cursor};
  return zx_mesh_object(r, keys, values, 3);
}

static int restart_stale(ZxRuntime *r, const ZxHeap *body, ZxValue state) {
  double since;
  Cursor saved;
  const ZxHeap *cursor = text(zx_mesh_field(r, state, "cursor"));
  if (!cursor->length || !version_at(body, "since_server_version", &since) ||
      !parse_cursor(r, cursor, &saved) || saved.version >= since) {
    return 0;
  }
  set(r, state, "pending", zx_boolean(0));
  set(r, state, "cursor", zx_utf8(r, ""));
  return 1;
}

static int valid_limit(ZxValue limit, int maximum) {
  return limit.type == ZX_NUMBER && limit.number >= 1 && limit.number <= maximum &&
         floor(limit.number) == limit.number;
}

static const char *const page_fields[] = {"protocol_version",
                                          "app_id",
                                          "user_id_hash",
                                          "client_id",
                                          "since_server_version",
                                          "client_clock",
                                          "client_capabilities",
                                          "encrypted_records",
                                          "public_id",
                                          "include_metadata",
                                          "record_encoding",
                                          "record_cursor"};

enum { PAGE_FIELDS = sizeof page_fields / sizeof *page_fields };

static void append_ascii(uint16_t **out, const char *s) {
  while (*s) {
    *(*out)++ = (unsigned char)*s++;
  }
}

static ZxValue build_page(ZxRuntime *r, const ZxHeap *body, ZxValue state,
                          ZxValue limit, int download_only) {
  if (!valid_limit(limit, MAX_RECORD_LIMIT) || !complete(body)) {
    return zx_void();
  }
  const ZxHeap *cursor = text(zx_mesh_field(r, state, "cursor"));
  Cursor parsed;
  size_t cursor_end;
  if (cursor->length &&
      (!parse_cursor(r, cursor, &parsed) || !span_end(cursor, 0, &cursor_end) ||
       cursor_end != cursor->length)) {
    return zx_void();
  }

  char prefix[64];
  size_t units =
      (size_t)snprintf(prefix, sizeof prefix,
                       "{\"encrypted_records_only\":true,\"record_limit\":%d",
                       (int)limit.number) +
      1;
  size_t bytes = units;
  Span fields[PAGE_FIELDS];
  for (size_t i = 0; i < PAGE_FIELDS; i++) {
    const char *name = page_fields[i];
    if (i == PAGE_FIELDS - 1) {
      fields[i] = (Span){cursor->text, cursor->length};
    } else if (download_only && !strcmp(name, "encrypted_records")) {
      static const uint16_t array[] = {'[', ']'};
      fields[i] = (Span){array, 2};
    } else {
      fields[i] = raw_field(body, name);
    }
    if (fields[i].length) {
      size_t syntax = strlen(name) + 4;
      units += syntax + fields[i].length;
      bytes += syntax + utf8_size(fields[i].text, fields[i].length);
    }
  }
  if (bytes > utf8_size(body->text, body->length) + PAGE_SLACK) {
    return zx_void();
  }
  ZxValue result = zx_heap_value(r, ZX_STRING, units);
  uint16_t *out = result.heap->text;
  append_ascii(&out, prefix);
  for (size_t i = 0; i < PAGE_FIELDS; i++) {
    if (fields[i].length) {
      append_ascii(&out, ",\"");
      append_ascii(&out, page_fields[i]);
      append_ascii(&out, "\":");
      memcpy(out, fields[i].text, fields[i].length * sizeof *out);
      out += fields[i].length;
    }
  }
  *out = '}';
  return result;
}

static ZxValue accept_page(ZxRuntime *r, const ZxHeap *body, const ZxHeap *response,
                           ZxValue state, ZxValue limit) {
  if (!valid_limit(limit, MAX_RECORD_LIMIT) || !complete(response)) {
    return zx_void();
  }
  ZxValue enabled = zx_mesh_field(r, state, "enabled");
  ZxValue saved = zx_mesh_field(r, state, "cursor");
  int marked = span_is(raw_field(response, "encrypted_records_only"), "true");
  if (!zx_truth(enabled)) {
    return marked ? zx_void()
                  : page_state(r, enabled, zx_mesh_field(r, state, "pending"), saved);
  }
  double since, server;
  if (!marked || !span_is(raw_field(response, "protocol_version"), "6") ||
      !version_at(body, "since_server_version", &since) ||
      !version_at(response, "server_version", &server) || server < since) {
    return zx_void();
  }
  size_t changes = field_at(response, 0, "changes");
  if (unit(response, changes) != '{') {
    return zx_void();
  }
  size_t records_at = field_at(response, changes, "encrypted_records");
  int records = records_at == SIZE_MAX ? 0 : zx_json_array_count(response, records_at);
  if (records < 0 || records > limit.number) {
    return zx_void();
  }
  Span done = raw_field(response, "changes_complete");
  Span cursor = raw_field(response, "record_cursor");
  const ZxHeap *previous_text = text(saved);
  Cursor previous = {0};
  if (previous_text->length &&
      (!parse_cursor(r, previous_text, &previous) || server < previous.version)) {
    return zx_void();
  }
  if (span_is(done, "true")) {
    return !cursor.length || span_is(cursor, "null")
               ? page_state(r, enabled, zx_boolean(0), zx_utf8(r, ""))
               : zx_void();
  }
  if (!span_is(done, "false") || !records ||
      utf8_size(cursor.text, cursor.length) > CURSOR_MAX) {
    return zx_void();
  }
  ZxValue raw = zx_string(r, cursor.text, cursor.length);
  Cursor next;
  if (!parse_cursor(r, raw.heap, &next) || next.version < since ||
      next.version > server ||
      (previous_text->length && !cursor_after(r, next, previous))) {
    return zx_void();
  }
  return page_state(r, enabled, zx_boolean(1), raw);
}

static ZxValue native_cursor(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  Cursor cursor;
  if (!n || !parse_cursor(r, text(a[0]), &cursor)) {
    return zx_void();
  }
  const char *keys[] = {"version", "collection", "id"};
  ZxValue values[] = {zx_number(cursor.version), cursor.collection, cursor.id};
  return zx_mesh_object(r, keys, values, 3);
}

static Cursor cursor_object(ZxRuntime *r, ZxValue value) {
  return (Cursor){zx_mesh_field(r, value, "version").number,
                  zx_mesh_field(r, value, "collection"), zx_mesh_field(r, value, "id")};
}

static ZxValue native_after(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return zx_boolean(n >= 2 &&
                    cursor_after(r, cursor_object(r, a[0]), cursor_object(r, a[1])));
}

static ZxValue native_restart(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return zx_boolean(n >= 2 && restart_stale(r, text(a[0]), a[1]));
}

static ZxValue native_build(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return n >= 3 ? build_page(r, text(a[0]), a[1], a[2], n > 3 && zx_truth(a[3]))
                : zx_void();
}

static ZxValue native_accept(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return n >= 4 ? accept_page(r, text(a[0]), text(a[1]), a[2], a[3]) : zx_void();
}

static ZxValue copy_fields(ZxRuntime *r, ZxValue source, const char *const *keys,
                           size_t count) {
  ZxValue values[count];
  for (size_t i = 0; i < count; i++) {
    values[i] = zx_mesh_field(r, source, keys[i]);
  }
  return zx_mesh_object(r, keys, values, count);
}

static ZxValue call_method(ZxRuntime *r, ZxValue object, const char *name,
                           const ZxValue *args, size_t count) {
  return zx_call(r, zx_mesh_field(r, object, name), args, count);
}

static ZxValue callback(ZxRuntime *r, ZxValue state, const char *name,
                        const ZxValue *args, size_t count) {
  return call_method(r, zx_mesh_field(r, state, "host"), name, args, count);
}

static ZxValue finish(ZxRuntime *r, ZxValue state, ZxValue result) {
  set(r, state, "sign", zx_void());
  set(r, state, "deviceSign", zx_void());
  set(r, state, "final", result);
  return result;
}

static ZxValue fail(ZxRuntime *r, ZxValue state, ZxValue code, ZxValue error) {
  const char *keys[] = {"state", "code", "transport"};
  ZxValue values[] = {zx_utf8(r, "error"), code, error};
  return finish(r, state, zx_mesh_object(r, keys, values, 3));
}

static ZxValue fail_code(ZxRuntime *r, ZxValue state, int code) {
  return fail(r, state, zx_number(code), zx_utf8(r, ""));
}

static ZxValue pending(ZxRuntime *r) {
  const char *keys[] = {"state", "stage"};
  ZxValue values[] = {zx_utf8(r, "pending"), zx_utf8(r, "sync")};
  return zx_mesh_object(r, keys, values, 2);
}

static ZxValue current_or_pending(ZxRuntime *r, ZxValue state) {
  ZxValue final = zx_mesh_field(r, state, "final");
  return final.type == ZX_VOID ? pending(r) : final;
}

static ZxValue prepare_page_options(ZxRuntime *r, ZxValue state, ZxValue body) {
  ZxValue sign = zx_mesh_field(r, state, "sign");
  ZxValue device_sign = zx_mesh_field(r, state, "deviceSign");
  if (sign.type == ZX_VOID || device_sign.type == ZX_VOID) {
    return zx_void();
  }
  const char *device_keys[] = {"keyId", "publicKey", "sign"};
  ZxValue device[] = {zx_mesh_field(r, state, "deviceKeyId"),
                      zx_mesh_field(r, state, "devicePublicKey"), device_sign};
  const char *keys[] = {"origin", "account", "appId", "session",    "device",  "sign",
                        "now",    "random",  "body",  "registered", "maxBytes"};
  ZxValue values[] = {zx_mesh_field(r, state, "origin"),
                      zx_mesh_field(r, state, "account"),
                      zx_mesh_field(r, state, "appId"),
                      zx_mesh_field(r, state, "session"),
                      zx_mesh_object(r, device_keys, device, 3),
                      sign,
                      zx_mesh_field(r, state, "now"),
                      zx_mesh_field(r, state, "random"),
                      body,
                      zx_mesh_field(r, state, "registeredHint"),
                      zx_mesh_field(r, state, "maxBytes")};
  return zx_mesh_object(r, keys, values, sizeof keys / sizeof *keys);
}

static void begin_page(ZxRuntime *r, ZxValue state) {
  int hosted = zx_mesh_field(r, state, "host").type != ZX_NULL;
  ZxValue limit = zx_mesh_field(r, state, "recordLimit");
  int download_only = zx_truth(zx_mesh_field(r, state, "downloadOnly"));
  ZxValue maximum = download_only ? zx_number(0) : limit;
  ZxValue body = hosted ? callback(r, state, "prepare", &maximum, 1)
                        : zx_mesh_field(r, state, "appBody");
  if (!text(body)->length) {
    fail_code(r, state, 3);
    return;
  }
  ZxValue durable = zx_mesh_field(r, state, "pageState");
  if (hosted && zx_truth(zx_mesh_field(r, durable, "enabled"))) {
    restart_stale(r, text(body), durable);
    /* A synchronous prepare callback can reenter the operation. Read the
     * current arguments as the original flow does after it returns. */
    limit = zx_mesh_field(r, state, "recordLimit");
    download_only = zx_truth(zx_mesh_field(r, state, "downloadOnly"));
    body = build_page(r, text(body), durable, limit, download_only);
    if (body.type == ZX_VOID) {
      fail_code(r, state, 3);
      return;
    }
  }
  set(r, state, "pageBody", body);
  ZxValue options = prepare_page_options(r, state, body);
  if (options.type == ZX_VOID) {
    fail_code(r, state, 5);
    return;
  }
  ZxValue page = zx_call(r, zx_mesh_field(r, state, "start"), &options, 1);
  set(r, state, "page", page);
}

static ZxValue page_failed(ZxRuntime *r, ZxValue state, ZxValue result) {
  ZxValue code = zx_mesh_field(r, result, "code");
  ZxValue transport = zx_mesh_field(r, result, "transport");
  if (zx_mesh_field(r, state, "host").type != ZX_NULL && code.type == ZX_NUMBER &&
      code.number == 6) {
    ZxValue durable = zx_mesh_field(r, state, "pageState");
    if (zx_mesh_text_is(transport, "size")) {
      double limit = zx_mesh_field(r, state, "recordLimit").number;
      if (!zx_truth(zx_mesh_field(r, durable, "enabled"))) {
        ZxValue next = page_state(r, zx_boolean(1), zx_boolean(1),
                                  zx_mesh_field(r, durable, "cursor"));
        if (!zx_truth(callback(r, state, "save", &next, 1))) {
          return fail_code(r, state, 3);
        }
        set(r, durable, "enabled", zx_boolean(1));
        set(r, durable, "pending", zx_boolean(1));
        set(r, state, "downloadOnly", zx_boolean(1));
        begin_page(r, state);
        return current_or_pending(r, state);
      }
      if (limit > 1) {
        set(r, state, "recordLimit", zx_number(floor(limit / 2)));
        begin_page(r, state);
        return current_or_pending(r, state);
      }
    } else {
      double retries = zx_mesh_field(r, state, "transferRetries").number;
      if (retries < 2) {
        set(r, state, "transferRetries", zx_number(retries + 1));
        begin_page(r, state);
        return current_or_pending(r, state);
      }
    }
  }
  return fail(r, state, code, transport);
}

static ZxValue page_ready(ZxRuntime *r, ZxValue state, ZxValue result) {
  ZxValue status = zx_mesh_field(r, result, "status");
  ZxValue hint = zx_mesh_field(r, result, "registration");
  if (hint.type != ZX_NULL) {
    set(r, state, "registration", hint);
    set(r, state, "registeredHint", hint);
  } else {
    set(r, state, "registeredHint", zx_void());
  }
  ZxValue body = zx_mesh_field(r, result, "body");
  if (zx_mesh_field(r, state, "host").type != ZX_NULL) {
    ZxValue durable = zx_mesh_field(r, state, "pageState");
    ZxValue page_body = zx_mesh_field(r, state, "pageBody");
    ZxValue limit = zx_mesh_field(r, state, "recordLimit");
    ZxValue accepted = accept_page(r, text(page_body), text(body), durable, limit);
    if (accepted.type == ZX_VOID) {
      return fail_code(r, state, 3);
    }
    ZxRoots roots = {r->roots, &accepted, 1};
    r->roots = &roots;
    ZxValue args[] = {body, accepted};
    int agreed = zx_truth(callback(r, state, "accept", args, 2));
    int continuing = 0;
    if (agreed) {
      ZxValue is_pending = zx_mesh_field(r, accepted, "pending");
      set(r, durable, "enabled", zx_mesh_field(r, accepted, "enabled"));
      set(r, durable, "pending", is_pending);
      set(r, durable, "cursor", zx_mesh_field(r, accepted, "cursor"));
      set(r, state, "transferRetries", zx_number(0));
      continuing = zx_truth(is_pending);
    }
    r->roots = roots.parent;
    if (!agreed) {
      return fail_code(r, state, 3);
    }
    if (continuing) {
      set(r, state, "downloadOnly", zx_boolean(1));
      begin_page(r, state);
      return current_or_pending(r, state);
    }
  }
  const char *scope_keys[] = {"origin", "accountId", "appId"};
  ZxValue scope[] = {zx_mesh_field(r, state, "origin"),
                     zx_mesh_field(r, zx_mesh_field(r, state, "account"), "accountId"),
                     zx_mesh_field(r, state, "appId")};
  const char *keys[] = {"state", "scope", "status", "body", "registration"};
  ZxValue values[] = {zx_utf8(r, "ready"), zx_mesh_object(r, scope_keys, scope, 3),
                      status, body, zx_mesh_field(r, state, "registration")};
  return finish(r, state, zx_mesh_object(r, keys, values, 5));
}

static ZxValue cancel(ZxRuntime *r, ZxValue state) {
  ZxValue final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue page = zx_mesh_field(r, state, "page");
  if (page.type != ZX_VOID) {
    call_method(r, page, "cancel", NULL, 0);
  }
  const char *keys[] = {"state"};
  ZxValue values[] = {zx_utf8(r, "cancelled")};
  return finish(r, state, zx_mesh_object(r, keys, values, 1));
}

static ZxValue cancel_sync(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)a;
  (void)n;
  return cancel(r, self.heap->items[0]);
}

static ZxValue poll_sync(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)a;
  (void)n;
  ZxValue state = self.heap->items[0];
  ZxValue final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue page = zx_mesh_field(r, state, "page");
  if (page.type == ZX_VOID) {
    return fail(r, state, zx_number(6), zx_utf8(r, "protocol"));
  }
  ZxValue result = call_method(r, page, "poll", NULL, 0);
  ZxRoots roots = {r->roots, &result, 1};
  r->roots = &roots;
  ZxValue status = zx_mesh_field(r, result, "state");
  if (zx_mesh_text_is(status, "pending")) {
    final = pending(r);
  } else if (zx_mesh_text_is(status, "cancelled")) {
    final = cancel(r, state);
  } else if (zx_mesh_text_is(status, "error")) {
    final = page_failed(r, state, result);
  } else {
    final = page_ready(r, state, result);
  }
  r->roots = roots.parent;
  return final;
}

static ZxValue start_sync(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  if (n < 3) {
    return zx_void();
  }
  ZxValue options = a[0], host = a[1];
  /* Both absent values select the single-request flow without a durable host. */
  if (host.type == ZX_VOID) {
    host = zx_null();
  }
  const char *account_keys[] = {"accountId", "clientId"};
  ZxValue account =
      copy_fields(r, zx_mesh_field(r, options, "account"), account_keys, 2);
  ZxValue bound = zx_mesh_field(r, options, "session");
  const char *session_keys[] = {"token",      "alias",        "aliasKnown",
                                "picture",    "pictureKnown", "expiresIn",
                                "serverTime", "loginTime",    "expiresAt"};
  const char *bound_keys[] = {"origin", "accountId", "clientId", "value"};
  ZxValue session[] = {
      zx_mesh_field(r, bound, "origin"), zx_mesh_field(r, bound, "accountId"),
      zx_mesh_field(r, bound, "clientId"),
      copy_fields(r, zx_mesh_field(r, bound, "value"), session_keys, 9)};
  const char *hint_keys[] = {"server", "account",   "app",      "client",
                             "device", "publicKey", "expiresAt"};
  ZxValue given = zx_mesh_field(r, options, "registered");
  ZxValue hint = given.type == ZX_VOID ? given : copy_fields(r, given, hint_keys, 7);
  ZxValue device = zx_mesh_field(r, options, "device");
  ZxValue durable = page_state(r, zx_boolean(0), zx_boolean(0), zx_utf8(r, ""));
  ZxValue max_bytes = zx_mesh_field(r, options, "maxBytes");
  const char *keys[] = {"origin",         "appId",          "account",
                        "session",        "deviceKeyId",    "devicePublicKey",
                        "sign",           "deviceSign",     "now",
                        "random",         "appBody",        "maxBytes",
                        "registeredHint", "registration",   "host",
                        "start",          "pageState",      "recordLimit",
                        "downloadOnly",   "transferRetries"};
  ZxValue values[] = {zx_mesh_node_origin(r, zx_mesh_field(r, options, "origin")),
                      zx_mesh_field(r, options, "appId"),
                      account,
                      zx_mesh_object(r, bound_keys, session, 4),
                      zx_mesh_field(r, device, "keyId"),
                      zx_mesh_field(r, device, "publicKey"),
                      zx_mesh_field(r, options, "sign"),
                      zx_mesh_field(r, device, "sign"),
                      zx_mesh_field(r, options, "now"),
                      zx_mesh_field(r, options, "random"),
                      zx_mesh_field(r, options, "body"),
                      max_bytes,
                      hint,
                      zx_null(),
                      host,
                      a[2],
                      durable,
                      zx_number(DEFAULT_RECORD_LIMIT),
                      zx_boolean(0),
                      zx_number(0)};
  ZxValue state = zx_mesh_object(r, keys, values, sizeof keys / sizeof *keys);
  ZxRoots roots = {r->roots, &state, 1};
  r->roots = &roots;
  if (max_bytes.type != ZX_VOID && !valid_limit(max_bytes, MAX_REPLY_BYTES)) {
    fail_code(r, state, 3);
  } else if (host.type == ZX_NULL) {
    begin_page(r, state);
  } else if (!zx_truth(callback(r, state, "load", &durable, 1))) {
    fail_code(r, state, 3);
  } else {
    int download_only = zx_truth(zx_mesh_field(r, durable, "enabled")) &&
                        zx_truth(zx_mesh_field(r, durable, "pending"));
    set(r, state, "downloadOnly", zx_boolean(download_only));
    begin_page(r, state);
  }
  const char *methods[] = {"poll", "cancel"};
  ZxValue closures[] = {zx_native_closure(r, poll_sync, &state, 1),
                        zx_native_closure(r, cancel_sync, &state, 1)};
  r->roots = roots.parent;
  return zx_mesh_object(r, methods, closures, 2);
}

void zx_mesh_register_sync(ZxRuntime *r) {
  zx_register_native(r, "mesh.parseRecordCursor", native_cursor);
  zx_register_native(r, "mesh.cursorAfter", native_after);
  zx_register_native(r, "mesh.restartStaleSyncPage", native_restart);
  zx_register_native(r, "mesh.buildSyncPageRequest", native_build);
  zx_register_native(r, "mesh.acceptSyncResponse", native_accept);
  zx_register_native(r, "mesh.startSync", start_sync);
}
