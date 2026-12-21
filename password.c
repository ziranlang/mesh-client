#include "wire.h"
#include "ziran_crypto.h"
#include "zx/json.h"
#include <stdlib.h>
#include <string.h>

// Mesh password credential v1 client: salt lookup, Argon2id proof, password
// grants, signed enrollment and change, session logout and node capability.
// The host supplies HTTP, Argon2id and ML-DSA providers; passwords leave this
// file only as Argon2id input.

static const char PASSWORD_DOMAIN[] = "mesh-account-password-v1\n";
static const char ENROLL_PATH[] = "/api/v1/account/password";
static const char CHANGE_PATH[] = "/api/v1/account/password/change";

enum {
  PASSWORD_MAX_BYTES = 1024,
  PASSWORD_REPLY_MAX = 4095,
  LOGIN_REPLY_MAX = 8191,
  NODE_REPLY_MAX = 65535,
  GRANT_MIN = 16,
  GRANT_MAX = 512
};

static ZxValue state_result(ZxRuntime *r, const char *state) {
  return zx_mesh_object(r, (const char *const[]){"state"},
                        (ZxValue[]){zx_utf8(r, state)}, 1);
}

static ZxValue error_result(ZxRuntime *r, const char *error) {
  return zx_mesh_object(r, (const char *const[]){"state", "error"},
                        (ZxValue[]){zx_utf8(r, "error"), zx_utf8(r, error)}, 2);
}

static int has_state(ZxRuntime *r, ZxValue reply, const char *state) {
  return zx_mesh_text_is(zx_mesh_field(r, reply, "state"), state);
}

static void set(ZxRuntime *r, ZxValue state, const char *name, ZxValue value) {
  zx_set(r, state, zx_utf8(r, name), value);
}

static int safe_id(ZxValue id) {
  return id.type == ZX_NUMBER && id.number >= 1 && id.number <= 2147483647.0 &&
         floor(id.number) == id.number;
}

static int safe_integer(ZxValue value) {
  return value.type == ZX_NUMBER && value.number >= 0 &&
         value.number <= 9007199254740991.0 && floor(value.number) == value.number;
}

static int status_is(ZxRuntime *r, ZxValue reply, double status) {
  ZxValue code = zx_mesh_field(r, reply, "status");
  return code.type == ZX_NUMBER && code.number == status;
}

static ZxValue call_method(ZxRuntime *r, ZxValue target, const char *method,
                           ZxValue *args, size_t count) {
  ZxRoots root = {r->roots, args, count};
  r->roots = &root;
  ZxValue result = zx_call(r, zx_mesh_field(r, target, method), args, count);
  r->roots = root.parent;
  return result;
}

// Password text is the exact UTF-8 encoding of what was typed: 1-1024 bytes,
// any characters, but never an unpaired UTF-16 surrogate.
static int password_text(ZxValue text) {
  if (text.type != ZX_STRING || !text.heap->length ||
      text.heap->length > PASSWORD_MAX_BYTES) {
    return 0;
  }
  size_t bytes = 0;
  const uint16_t *units = text.heap->text;
  for (size_t i = 0; i < text.heap->length; i++) {
    unsigned c = units[i];
    if (c >= 0xd800 && c <= 0xdbff) {
      if (i + 1 >= text.heap->length || units[i + 1] < 0xdc00 ||
          units[i + 1] > 0xdfff) {
        return 0;
      }
      i++;
      bytes += 4;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return 0;
    } else {
      bytes += c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
    }
  }
  return bytes <= PASSWORD_MAX_BYTES;
}

static int name_space(unsigned c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

// Mirrors the node: ASCII names are trimmed, lowercased and lose one leading
// '@'. A name is a 64-hex public account ID or a 4-32 character alias.
static ZxValue password_name(ZxRuntime *r, ZxValue text) {
  if (text.type != ZX_STRING || text.heap->length > 128) {
    return zx_void();
  }
  const uint16_t *units = text.heap->text;
  size_t start = 0, end = text.heap->length;
  for (size_t i = 0; i < end; i++) {
    if (units[i] > 127) {
      return zx_void();
    }
  }
  while (start < end && name_space(units[start])) {
    start++;
  }
  while (end > start && name_space(units[end - 1])) {
    end--;
  }
  if (start < end && units[start] == '@') {
    start++;
  }
  size_t count = end - start;
  if (count < 4 || count > 64 || (count > 32 && count != 64)) {
    return zx_void();
  }
  uint16_t name[64];
  int hex = count == 64;
  for (size_t i = 0; i < count; i++) {
    unsigned c = units[start + i];
    c = c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
    int digit = c >= '0' && c <= '9';
    int letter = c >= 'a' && c <= 'z';
    if (hex && !digit && !(c >= 'a' && c <= 'f')) {
      return zx_void();
    }
    if (!digit && !letter && c != '_') {
      return zx_void();
    }
    name[i] = (uint16_t)c;
  }
  return zx_string(r, name, count);
}

static ZxValue byte_array(ZxRuntime *r, const uint8_t *bytes, size_t length) {
  ZxValue values[length ? length : 1];
  for (size_t i = 0; i < length; i++) {
    values[i] = zx_number(bytes[i]);
  }
  return zx_array(r, values, length);
}

static void clear_array(ZxRuntime *r, ZxValue array) {
  if (array.type != ZX_ARRAY) {
    return;
  }
  for (size_t i = 0; i < array.heap->length; i++) {
    zx_set(r, array, zx_number((double)i), zx_number(0));
  }
}

static ZxValue password_proof(ZxRuntime *r, ZxValue derived) {
  uint8_t key[32];
  if (!zx_mesh_read_bytes(derived, key, sizeof key)) {
    return zx_void();
  }
  ZxCryptoBytes parts[] = {
      {(const uint8_t *)PASSWORD_DOMAIN, sizeof PASSWORD_DOMAIN - 1},
      {key, sizeof key}};
  uint8_t digest[32];
  zx_crypto_digest(ZX_CRYPTO_SHA256, parts, 2, digest);
  zx_crypto_clear(key, sizeof key);
  char hex[64];
  zx_hex_encode(digest, hex, sizeof digest);
  zx_crypto_clear(digest, sizeof digest);
  ZxValue proof = zx_utf8_bytes(r, hex, sizeof hex);
  zx_crypto_clear(hex, sizeof hex);
  return proof;
}

static ZxValue erase_secrets(ZxRuntime *r, ZxValue state) {
  static const char *const secrets[] = {"password", "newPassword", "proof",
                                        "newProof", "sign",        "twoFactor",
                                        "body",     "session"};
  for (size_t i = 0; i < sizeof secrets / sizeof *secrets; i++) {
    set(r, state, secrets[i], zx_void());
  }
  return state;
}

static ZxValue finish(ZxRuntime *r, ZxValue state, ZxValue result) {
  ZxRoots root = {r->roots, &result, 1};
  r->roots = &root;
  ZxValue id = zx_mesh_field(r, state, "id");
  if (safe_id(id)) {
    zx_mesh_transport_call(r, state, "cancel", id);
  }
  set(r, state, "id", zx_number(0));
  ZxValue job = zx_mesh_field(r, state, "job");
  if (safe_id(job)) {
    ZxValue derivation = zx_mesh_field(r, state, "derivation");
    call_method(r, derivation, "cancel", &job, 1);
  }
  set(r, state, "job", zx_number(0));
  erase_secrets(r, state);
  set(r, state, "final", result);
  r->roots = root.parent;
  return result;
}

static ZxValue fail(ZxRuntime *r, ZxValue state, const char *error) {
  return finish(r, state, error_result(r, error));
}

static ZxValue pending(ZxRuntime *r) {
  return state_result(r, "pending");
}

static ZxValue header(ZxRuntime *r, const char *name, ZxValue value) {
  return zx_mesh_header(r, name, value);
}

static ZxValue json_headers(ZxRuntime *r) {
  ZxValue json = zx_utf8(r, "application/json");
  ZxValue headers[] = {header(r, "Accept", json), header(r, "Content-Type", json)};
  return zx_array(r, headers, 2);
}

static int send(ZxRuntime *r, ZxValue state, const char *method, ZxValue path,
                ZxValue headers, ZxValue body, int max_bytes) {
  ZxValue url = zx_binary(r, 0, zx_mesh_field(r, state, "origin"), path);
  const char *fields[] = {"url", "method", "headers", "body", "timeout", "maxBytes"};
  ZxValue values[] = {url,  zx_utf8(r, method), headers,
                      body, zx_number(10000),   zx_number(max_bytes)};
  ZxValue reply =
      zx_mesh_transport_call(r, state, "start", zx_mesh_object(r, fields, values, 6));
  ZxValue id = zx_mesh_field(r, reply, "id");
  if (!has_state(r, reply, "started") || !safe_id(id)) {
    return 0;
  }
  set(r, state, "id", id);
  return 1;
}

static int send_json(ZxRuntime *r, ZxValue state, const char *path,
                     const char *const *names, const ZxValue *values, size_t count) {
  ZxValue body = zx_json_stringify(r, zx_mesh_object(r, names, values, count));
  ZxRoots root = {r->roots, &body, 1};
  r->roots = &root;
  int sent = send(r, state, "POST", zx_utf8(r, path), json_headers(r), body,
                  PASSWORD_REPLY_MAX);
  r->roots = root.parent;
  return sent;
}

// 0 while pending, 1 with a completed reply in *reply, -1 once finished.
static int poll_http(ZxRuntime *r, ZxValue state, ZxValue *reply) {
  ZxValue id = zx_mesh_field(r, state, "id");
  *reply = zx_mesh_transport_call(r, state, "poll", id);
  if (has_state(r, *reply, "pending")) {
    return 0;
  }
  if (has_state(r, *reply, "started")) {
    return 0;
  }
  set(r, state, "id", zx_number(0));
  if (!has_state(r, *reply, "done")) {
    fail(r, state, "node");
    return -1;
  }
  return 1;
}

static ZxValue reply_object(ZxRuntime *r, ZxValue reply) {
  ZxValue body = zx_mesh_field(r, reply, "body");
  if (!zx_mesh_utf8_under(r, body, NODE_REPLY_MAX + 1)) {
    return zx_void();
  }
  return zx_mesh_decode_object(r, body);
}

static ZxValue reply_error(ZxRuntime *r, ZxValue reply) {
  return zx_mesh_field(r, reply_object(r, reply), "error");
}

static const char *common_error(ZxRuntime *r, ZxValue reply) {
  // An old node answers 404 or, behind its documentation route, 405.
  if (status_is(r, reply, 404) || status_is(r, reply, 405)) {
    return "unavailable";
  }
  if (status_is(r, reply, 429)) {
    return "rate-limit";
  }
  return "node";
}

static int start_derive(ZxRuntime *r, ZxValue state, const char *secret, ZxValue salt) {
  ZxValue password = zx_mesh_field(r, state, secret);
  set(r, state, secret, zx_void());
  if (!password_text(password) || !zx_mesh_hex(salt, 32)) {
    return 0;
  }
  uint8_t salt_bytes[16];
  zx_hex_decode(salt.heap->text, salt_bytes, sizeof salt_bytes);
  size_t length;
  char *bytes = zx_to_utf8_bytes(r, password, &length);
  ZxValue inputs[3];
  inputs[0] = byte_array(r, (const uint8_t *)bytes, length);
  zx_crypto_clear(bytes, length);
  free(bytes);
  ZxRoots root = {r->roots, inputs, 1};
  r->roots = &root;
  inputs[1] = byte_array(r, salt_bytes, sizeof salt_bytes);
  root.count = 2;
  const char *options[] = {"memoryKiB", "passes", "lanes", "length"};
  ZxValue sizes[] = {zx_number(65536), zx_number(3), zx_number(1), zx_number(32)};
  inputs[2] = zx_mesh_object(r, options, sizes, 4);
  root.count = 3;
  ZxValue derivation = zx_mesh_field(r, state, "derivation");
  ZxValue reply = call_method(r, derivation, "start", inputs, 3);
  clear_array(r, inputs[0]);
  r->roots = root.parent;
  ZxValue id = zx_mesh_field(r, reply, "id");
  if (has_state(r, reply, "started") && safe_id(id)) {
    set(r, state, "job", id);
    return 1;
  }
  if (has_state(r, reply, "done")) {
    clear_array(r, zx_mesh_field(r, reply, "bytes"));
  }
  return 0;
}

// 0 while pending, 1 with the proof stored in `target`, -1 once finished.
static int poll_derive(ZxRuntime *r, ZxValue state, const char *target) {
  ZxValue job = zx_mesh_field(r, state, "job");
  ZxValue derivation = zx_mesh_field(r, state, "derivation");
  ZxValue reply = call_method(r, derivation, "poll", &job, 1);
  if (has_state(r, reply, "pending") || has_state(r, reply, "started")) {
    return 0;
  }
  set(r, state, "job", zx_number(0));
  ZxRoots root = {r->roots, &reply, 1};
  r->roots = &root;
  ZxValue bytes = zx_mesh_field(r, reply, "bytes");
  ZxValue proof = has_state(r, reply, "done") ? password_proof(r, bytes) : zx_void();
  clear_array(r, bytes);
  r->roots = root.parent;
  if (proof.type == ZX_VOID) {
    fail(r, state, has_state(r, reply, "cancelled") ? "cancelled" : "derivation");
    return -1;
  }
  set(r, state, target, proof);
  return 1;
}

static ZxValue operation(ZxRuntime *r, ZxValue state, ZxNative poll, ZxNative cancel) {
  return zx_mesh_object(r, (const char *const[]){"poll", "cancel"},
                        (ZxValue[]){zx_native_closure(r, poll, &state, 1),
                                    zx_native_closure(r, cancel, &state, 1)},
                        2);
}

static ZxValue cancel_operation(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)a;
  (void)n;
  ZxValue state = self.heap->items[0];
  ZxValue final = zx_mesh_field(r, state, "final");
  return final.type == ZX_VOID ? finish(r, state, state_result(r, "cancelled")) : final;
}

static ZxValue new_state(ZxRuntime *r, ZxValue options, ZxValue transport,
                         const char *stage) {
  const char *fields[] = {"origin", "transport", "derivation", "stage",
                          "id",     "job",       "final"};
  ZxValue values[] = {zx_mesh_node_origin(r, zx_mesh_field(r, options, "origin")),
                      transport,
                      zx_mesh_field(r, options, "derivation"),
                      zx_utf8(r, stage),
                      zx_number(0),
                      zx_number(0),
                      zx_void()};
  return zx_mesh_object(r, fields, values, 7);
}

static void copy(ZxRuntime *r, ZxValue state, ZxValue options, const char *name) {
  set(r, state, name, zx_mesh_field(r, options, name));
}

static int stage_is(ZxRuntime *r, ZxValue state, const char *stage) {
  return zx_mesh_text_is(zx_mesh_field(r, state, "stage"), stage);
}

static void stage(ZxRuntime *r, ZxValue state, const char *value) {
  set(r, state, "stage", zx_utf8(r, value));
}

static int request_salt(ZxRuntime *r, ZxValue state, ZxValue name) {
  return send_json(r, state, "/api/v1/account/password/salt",
                   (const char *const[]){"name"}, &name, 1);
}

static ZxValue read_salt(ZxRuntime *r, ZxValue state, ZxValue reply) {
  if (!status_is(r, reply, 200)) {
    return fail(r, state, status_is(r, reply, 400) ? "name" : common_error(r, reply));
  }
  ZxValue salt = zx_mesh_field(r, reply_object(r, reply), "salt");
  if (!zx_mesh_hex(salt, 32)) {
    return fail(r, state, "protocol");
  }
  set(r, state, "salt", salt);
  return salt;
}

static int grant_text(ZxValue grant) {
  if (grant.type != ZX_STRING || grant.heap->length < GRANT_MIN ||
      grant.heap->length > GRANT_MAX) {
    return 0;
  }
  for (size_t i = 0; i < grant.heap->length; i++) {
    unsigned c = grant.heap->text[i];
    if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
        c != '-' && c != '_') {
      return 0;
    }
  }
  return 1;
}

static int alias_text(ZxRuntime *r, ZxValue alias) {
  if (alias.type != ZX_STRING || !zx_mesh_utf8_under(r, alias, 40)) {
    return 0;
  }
  for (size_t i = 0; i < alias.heap->length; i++) {
    if (alias.heap->text[i] < 32) {
      return 0;
    }
  }
  return 1;
}

static ZxValue read_grant(ZxRuntime *r, ZxValue state, ZxValue reply) {
  if (!status_is(r, reply, 200)) {
    const char *error = status_is(r, reply, 401)   ? "password"
                        : status_is(r, reply, 400) ? "name"
                                                   : common_error(r, reply);
    return fail(r, state, error);
  }
  ZxValue value = reply_object(r, reply);
  ZxValue account = zx_mesh_field(r, value, "account_id");
  ZxValue alias = zx_mesh_field(r, value, "alias");
  ZxValue grant = zx_mesh_field(r, value, "grant");
  ZxValue expires = zx_mesh_field(r, value, "expires_at");
  ZxValue name = zx_mesh_field(r, state, "name");
  if (!zx_mesh_lower_hex(account, 64) || !grant_text(grant) || !safe_integer(expires) ||
      (alias.type != ZX_VOID && alias.type != ZX_NULL && !alias_text(r, alias)) ||
      (zx_mesh_hex(name, 64) && !zx_truth(zx_binary(r, 6, name, account)))) {
    return fail(r, state, "protocol");
  }
  if (alias.type != ZX_STRING) {
    alias = zx_utf8(r, "");
  }
  const char *fields[] = {"state", "accountId", "alias", "grant", "expiresAt"};
  ZxValue values[] = {zx_utf8(r, "ready"), account, alias, grant, expires};
  return finish(r, state, zx_mesh_object(r, fields, values, 5));
}

static ZxValue poll_verify(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)a;
  (void)n;
  ZxValue state = self.heap->items[0];
  ZxValue final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  if (stage_is(r, state, "derive")) {
    int derived = poll_derive(r, state, "proof");
    if (derived <= 0) {
      return derived ? zx_mesh_field(r, state, "final") : pending(r);
    }
    stage(r, state, "verify");
    const char *names[] = {"name", "proof", "client_id", "origin"};
    ZxValue values[] = {zx_mesh_field(r, state, "name"), zx_mesh_field(r, state, "proof"),
                        zx_mesh_field(r, state, "clientId"),
                        zx_mesh_field(r, state, "origin")};
    int sent = send_json(r, state, "/api/v1/account/password/verify", names, values, 4);
    set(r, state, "proof", zx_void());
    return sent ? pending(r) : fail(r, state, "node");
  }
  ZxValue reply;
  int polled = poll_http(r, state, &reply);
  if (polled <= 0) {
    return polled ? zx_mesh_field(r, state, "final") : pending(r);
  }
  ZxRoots root = {r->roots, &reply, 1};
  r->roots = &root;
  ZxValue result;
  if (stage_is(r, state, "salt")) {
    ZxValue salt = read_salt(r, state, reply);
    if (zx_mesh_field(r, state, "final").type != ZX_VOID) {
      result = zx_mesh_field(r, state, "final");
    } else if (!start_derive(r, state, "password", salt)) {
      result = fail(r, state, "derivation");
    } else {
      stage(r, state, "derive");
      result = pending(r);
    }
  } else {
    result = read_grant(r, state, reply);
  }
  r->roots = root.parent;
  return result;
}

static int client_text(ZxValue client) {
  if (client.type != ZX_STRING || client.heap->length < 8 ||
      client.heap->length > 128) {
    return 0;
  }
  for (size_t i = 0; i < client.heap->length; i++) {
    unsigned c = client.heap->text[i];
    if (c < 33 || c > 126) {
      return 0;
    }
  }
  return 1;
}

static ZxValue start_verify(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  if (n < 2) {
    return zx_void();
  }
  ZxValue state = new_state(r, a[0], a[1], "salt");
  ZxRoots root = {r->roots, &state, 1};
  r->roots = &root;
  ZxValue name = password_name(r, zx_mesh_field(r, a[0], "name"));
  set(r, state, "name", name);
  copy(r, state, a[0], "clientId");
  copy(r, state, a[0], "password");
  if (!zx_truth(zx_mesh_field(r, state, "origin"))) {
    fail(r, state, "origin");
  } else if (name.type == ZX_VOID) {
    fail(r, state, "name");
  } else if (!password_text(zx_mesh_field(r, state, "password"))) {
    fail(r, state, "password-text");
  } else if (!client_text(zx_mesh_field(r, state, "clientId"))) {
    fail(r, state, "client");
  } else if (!request_salt(r, state, name)) {
    fail(r, state, "node");
  }
  ZxValue result = operation(r, state, poll_verify, cancel_operation);
  r->roots = root.parent;
  return result;
}

// Signed account requests reuse the login challenge and signature domain.

static int request_challenge(ZxRuntime *r, ZxValue state) {
  ZxValue path = zx_mesh_challenge_path(r, zx_mesh_field(r, state, "accountId"));
  if (path.type == ZX_VOID) {
    return 0;
  }
  ZxRoots root = {r->roots, &path, 1};
  r->roots = &root;
  ZxValue accept = header(r, "Accept", zx_utf8(r, "application/json"));
  int sent = send(r, state, "GET", path, zx_array(r, &accept, 1), zx_utf8(r, ""),
                  PASSWORD_REPLY_MAX);
  r->roots = root.parent;
  return sent;
}

static ZxValue two_factor_failure(ZxRuntime *r, ZxValue state, ZxValue reply) {
  ZxValue args[] = {zx_mesh_field(r, reply, "status"), zx_mesh_field(r, reply, "body"),
                    zx_number(0)};
  ZxValue accepted = zx_mesh_accept_login(r, zx_void(), args, 3);
  ZxValue reason = zx_mesh_field(r, accepted, "twoFactor");
  if (reason.type != ZX_STRING) {
    return zx_void();
  }
  return finish(r, state,
                zx_mesh_object(r, (const char *const[]){"state", "error"},
                               (ZxValue[]){zx_utf8(r, "error"), reason}, 2));
}

static int send_signed(ZxRuntime *r, ZxValue state, const char *path, ZxValue reply) {
  if (!status_is(r, reply, 200)) {
    return 0;
  }
  ZxValue challenge = reply_object(r, reply);
  ZxValue nonce = zx_mesh_field(r, challenge, "nonce");
  ZxValue body = zx_mesh_field(r, state, "body");
  ZxValue sign = zx_mesh_field(r, state, "sign");
  set(r, state, "sign", zx_void());
  if (!zx_mesh_hex(nonce, 64) || body.type != ZX_STRING || sign.type == ZX_VOID) {
    return 0;
  }
  ZxValue keep[] = {body, sign, zx_void()};
  ZxRoots root = {r->roots, keep, 3};
  r->roots = &root;
  keep[2] = zx_mesh_signed_post(r, path, body, nonce);
  ZxValue signature = zx_call(r, sign, &keep[2], 1);
  int sent = 0;
  if (zx_mesh_hex(signature, MESH_MLDSA_SIGNATURE_HEX)) {
    keep[2] = signature;
    ZxValue json = zx_utf8(r, "application/json");
    ZxValue code = zx_mesh_field(r, state, "twoFactor");
    ZxValue headers[] = {header(r, "Accept", json), header(r, "Content-Type", json),
                         header(r, "X-Mesh-User", zx_mesh_field(r, state, "accountId")),
                         header(r, "X-Mesh-Signature", signature), zx_void()};
    size_t count = 4;
    if (code.type == ZX_STRING && code.heap->length) {
      headers[count++] = header(r, "X-Mesh-2FA", code);
    }
    sent = send(r, state, "POST", zx_utf8(r, path), zx_array(r, headers, count), body,
                LOGIN_REPLY_MAX);
  }
  r->roots = root.parent;
  set(r, state, "body", zx_void());
  set(r, state, "twoFactor", zx_void());
  return sent;
}

static int signed_text(ZxRuntime *r, ZxValue state, ZxValue options) {
  ZxValue keys = zx_mesh_field(r, options, "keys");
  ZxValue account = zx_mesh_field(r, keys, "accountId");
  ZxValue public_key = zx_mesh_field(r, keys, "publicKey");
  set(r, state, "accountId", account);
  set(r, state, "publicKey", public_key);
  copy(r, state, options, "clientId");
  copy(r, state, options, "operationId");
  copy(r, state, options, "now");
  ZxValue code = zx_mesh_field(r, options, "twoFactor");
  set(r, state, "twoFactor",
      code.type == ZX_STRING ? code : zx_utf8(r, ""));
  ZxValue signer_args[] = {keys, zx_mesh_field(r, options, "provider")};
  set(r, state, "sign", zx_mesh_account_signer(r, zx_void(), signer_args, 2));
  return zx_mesh_lower_hex(account, 64) &&
         zx_mesh_hex(public_key, MESH_MLDSA_PUBLIC_HEX) &&
         client_text(zx_mesh_field(r, state, "clientId")) &&
         zx_mesh_lower_hex(zx_mesh_field(r, state, "operationId"), 32) &&
         zx_mesh_two_factor_code(zx_mesh_field(r, state, "twoFactor"));
}

static const char *enroll_error(ZxRuntime *r, ZxValue reply) {
  ZxValue error = reply_error(r, reply);
  static const char *const known[][2] = {
      {"username taken", "username-taken"},
      {"username reserved", "username-reserved"},
      {"username premium", "username-premium"},
      {"username mismatch", "username-mismatch"},
      {"invalid username", "username-invalid"},
      {"password exists", "password-exists"},
      {"invalid password", "password"},
      {"no password", "no-password"}};
  for (size_t i = 0; i < sizeof known / sizeof *known; i++) {
    if (zx_mesh_text_is(error, known[i][0])) {
      return known[i][1];
    }
  }
  return common_error(r, reply);
}

static ZxValue read_enrollment(ZxRuntime *r, ZxValue state, ZxValue reply) {
  if (!status_is(r, reply, 200)) {
    ZxValue factor = two_factor_failure(r, state, reply);
    return factor.type == ZX_VOID ? fail(r, state, enroll_error(r, reply)) : factor;
  }
  ZxValue account = zx_mesh_field(r, state, "accountId");
  ZxValue reported = zx_mesh_field(r, reply_object(r, reply), "account_id");
  if (reported.type != ZX_VOID && !zx_truth(zx_binary(r, 6, reported, account))) {
    return fail(r, state, "protocol");
  }
  ZxValue args[] = {zx_mesh_field(r, reply, "status"), zx_mesh_field(r, reply, "body"),
                    zx_void()};
  ZxRoots root = {r->roots, args, 3};
  r->roots = &root;
  args[2] = zx_call(r, zx_mesh_field(r, state, "now"), NULL, 0);
  ZxValue accepted = zx_mesh_accept_login(r, zx_void(), args, 3);
  r->roots = root.parent;
  if (!has_state(r, accepted, "ready")) {
    return fail(r, state, "protocol");
  }
  const char *session_fields[] = {"origin", "accountId", "clientId", "value"};
  ZxValue session[] = {zx_mesh_field(r, state, "origin"), account,
                       zx_mesh_field(r, state, "clientId"),
                       zx_mesh_field(r, accepted, "session")};
  const char *fields[] = {"state", "session"};
  ZxValue values[] = {zx_utf8(r, "ready"),
                      zx_mesh_object(r, session_fields, session, 4)};
  return finish(r, state, zx_mesh_object(r, fields, values, 2));
}

static ZxValue poll_signed(ZxRuntime *r, ZxValue state, const char *path,
                           ZxValue (*read)(ZxRuntime *, ZxValue, ZxValue)) {
  ZxValue reply;
  int polled = poll_http(r, state, &reply);
  if (polled <= 0) {
    return polled ? zx_mesh_field(r, state, "final") : pending(r);
  }
  ZxRoots root = {r->roots, &reply, 1};
  r->roots = &root;
  ZxValue result;
  if (stage_is(r, state, "challenge")) {
    stage(r, state, "send");
    if (send_signed(r, state, path, reply)) {
      result = pending(r);
    } else {
      result = fail(r, state, status_is(r, reply, 429) ? "rate-limit" : "node");
    }
  } else {
    result = read(r, state, reply);
  }
  r->roots = root.parent;
  return result;
}

static ZxValue enroll_body(ZxRuntime *r, ZxValue state) {
  const char *names[] = {"user_id_hash", "public_key", "client_id", "operation_id",
                         "username",     "salt",       "proof"};
  ZxValue values[] = {zx_mesh_field(r, state, "accountId"),
                      zx_mesh_field(r, state, "publicKey"),
                      zx_mesh_field(r, state, "clientId"),
                      zx_mesh_field(r, state, "operationId"),
                      zx_mesh_field(r, state, "username"),
                      zx_mesh_field(r, state, "salt"),
                      zx_mesh_field(r, state, "proof")};
  return zx_json_stringify(r, zx_mesh_object(r, names, values, 7));
}

static ZxValue poll_enroll(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)a;
  (void)n;
  ZxValue state = self.heap->items[0];
  ZxValue final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  if (stage_is(r, state, "derive")) {
    int derived = poll_derive(r, state, "proof");
    if (derived <= 0) {
      return derived ? zx_mesh_field(r, state, "final") : pending(r);
    }
    set(r, state, "body", enroll_body(r, state));
    set(r, state, "proof", zx_void());
    stage(r, state, "challenge");
    return request_challenge(r, state) ? pending(r) : fail(r, state, "node");
  }
  return poll_signed(r, state, ENROLL_PATH, read_enrollment);
}

static ZxValue start_enroll(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  if (n < 2) {
    return zx_void();
  }
  ZxValue state = new_state(r, a[0], a[1], "derive");
  ZxRoots root = {r->roots, &state, 1};
  r->roots = &root;
  int valid = signed_text(r, state, a[0]);
  ZxValue username = zx_mesh_field(r, a[0], "username");
  ZxValue name = username.type == ZX_STRING && username.heap->length
                     ? password_name(r, username)
                     : zx_utf8(r, "");
  set(r, state, "username", name);
  copy(r, state, a[0], "salt");
  copy(r, state, a[0], "password");
  if (!zx_truth(zx_mesh_field(r, state, "origin"))) {
    fail(r, state, "origin");
  } else if (!valid) {
    fail(r, state, "account");
  } else if (name.type == ZX_VOID || zx_mesh_hex(name, 64)) {
    fail(r, state, "username-invalid");
  } else if (!password_text(zx_mesh_field(r, state, "password"))) {
    fail(r, state, "password-text");
  } else if (!zx_mesh_lower_hex(zx_mesh_field(r, state, "salt"), 32) ||
             !start_derive(r, state, "password", zx_mesh_field(r, state, "salt"))) {
    fail(r, state, "derivation");
  }
  ZxValue result = operation(r, state, poll_enroll, cancel_operation);
  r->roots = root.parent;
  return result;
}

static ZxValue read_change(ZxRuntime *r, ZxValue state, ZxValue reply) {
  if (!status_is(r, reply, 200)) {
    ZxValue factor = two_factor_failure(r, state, reply);
    return factor.type == ZX_VOID ? fail(r, state, enroll_error(r, reply)) : factor;
  }
  ZxValue status = zx_mesh_field(r, reply_object(r, reply), "status");
  return zx_mesh_text_is(status, "ok") ? finish(r, state, state_result(r, "changed"))
                                       : fail(r, state, "protocol");
}

static ZxValue change_body(ZxRuntime *r, ZxValue state) {
  const char *names[] = {"user_id_hash", "client_id", "operation_id",
                         "proof",        "salt",      "new_proof"};
  ZxValue values[] = {zx_mesh_field(r, state, "accountId"),
                      zx_mesh_field(r, state, "clientId"),
                      zx_mesh_field(r, state, "operationId"),
                      zx_mesh_field(r, state, "proof"),
                      zx_mesh_field(r, state, "newSalt"),
                      zx_mesh_field(r, state, "newProof")};
  return zx_json_stringify(r, zx_mesh_object(r, names, values, 6));
}

static ZxValue poll_change(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)a;
  (void)n;
  ZxValue state = self.heap->items[0];
  ZxValue final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  if (stage_is(r, state, "derive")) {
    int derived = poll_derive(r, state, "proof");
    if (derived <= 0) {
      return derived ? zx_mesh_field(r, state, "final") : pending(r);
    }
    stage(r, state, "derive-new");
    return start_derive(r, state, "newPassword", zx_mesh_field(r, state, "newSalt"))
               ? pending(r)
               : fail(r, state, "derivation");
  }
  if (stage_is(r, state, "derive-new")) {
    int derived = poll_derive(r, state, "newProof");
    if (derived <= 0) {
      return derived ? zx_mesh_field(r, state, "final") : pending(r);
    }
    set(r, state, "body", change_body(r, state));
    set(r, state, "proof", zx_void());
    set(r, state, "newProof", zx_void());
    stage(r, state, "challenge");
    return request_challenge(r, state) ? pending(r) : fail(r, state, "node");
  }
  if (stage_is(r, state, "salt")) {
    ZxValue reply;
    int polled = poll_http(r, state, &reply);
    if (polled <= 0) {
      return polled ? zx_mesh_field(r, state, "final") : pending(r);
    }
    ZxRoots root = {r->roots, &reply, 1};
    r->roots = &root;
    ZxValue salt = read_salt(r, state, reply);
    ZxValue result;
    if (zx_mesh_field(r, state, "final").type != ZX_VOID) {
      result = zx_mesh_field(r, state, "final");
    } else if (!start_derive(r, state, "password", salt)) {
      result = fail(r, state, "derivation");
    } else {
      stage(r, state, "derive");
      result = pending(r);
    }
    r->roots = root.parent;
    return result;
  }
  return poll_signed(r, state, CHANGE_PATH, read_change);
}

static ZxValue start_change(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  if (n < 2) {
    return zx_void();
  }
  ZxValue state = new_state(r, a[0], a[1], "salt");
  ZxRoots root = {r->roots, &state, 1};
  r->roots = &root;
  int valid = signed_text(r, state, a[0]);
  copy(r, state, a[0], "password");
  copy(r, state, a[0], "newPassword");
  copy(r, state, a[0], "newSalt");
  if (!zx_truth(zx_mesh_field(r, state, "origin"))) {
    fail(r, state, "origin");
  } else if (!valid) {
    fail(r, state, "account");
  } else if (!password_text(zx_mesh_field(r, state, "password")) ||
             !password_text(zx_mesh_field(r, state, "newPassword"))) {
    fail(r, state, "password-text");
  } else if (!zx_mesh_lower_hex(zx_mesh_field(r, state, "newSalt"), 32)) {
    fail(r, state, "derivation");
  } else if (!request_salt(r, state, zx_mesh_field(r, state, "accountId"))) {
    fail(r, state, "node");
  }
  ZxValue result = operation(r, state, poll_change, cancel_operation);
  r->roots = root.parent;
  return result;
}

// Logout revokes exactly the submitted bearer. A 401 means the node already
// considers it invalid, which is the outcome logout asks for.
static ZxValue poll_logout(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)a;
  (void)n;
  ZxValue state = self.heap->items[0];
  ZxValue final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue reply;
  int polled = poll_http(r, state, &reply);
  if (polled <= 0) {
    return polled ? zx_mesh_field(r, state, "final") : pending(r);
  }
  if (status_is(r, reply, 200) || status_is(r, reply, 401)) {
    return finish(r, state, state_result(r, "done"));
  }
  return fail(r, state, common_error(r, reply));
}

static ZxValue start_logout(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  if (n < 2) {
    return zx_void();
  }
  ZxValue state = new_state(r, a[0], a[1], "logout");
  ZxRoots root = {r->roots, &state, 1};
  r->roots = &root;
  ZxValue bound = zx_mesh_field(r, a[0], "session");
  ZxValue session = zx_mesh_field(r, bound, "value");
  ZxValue token = zx_mesh_field(r, session, "token");
  ZxValue account = zx_mesh_field(r, bound, "accountId");
  ZxValue origin = zx_mesh_field(r, state, "origin");
  if (!zx_truth(origin) ||
      !zx_truth(zx_binary(r, 6, zx_mesh_node_origin(r, zx_mesh_field(r, bound, "origin")),
                          origin))) {
    fail(r, state, "origin");
  } else if (token.type != ZX_STRING || !token.heap->length ||
             !zx_mesh_lower_hex(account, 64)) {
    fail(r, state, "session");
  } else {
    ZxValue bearer = zx_binary(r, 0, zx_utf8(r, "Bearer "), token);
    ZxValue json = zx_utf8(r, "application/json");
    ZxValue headers[] = {header(r, "Accept", json), header(r, "Authorization", bearer),
                         header(r, "X-Mesh-User", account)};
    if (!send(r, state, "POST", zx_utf8(r, "/api/v1/sync/logout"),
              zx_array(r, headers, 3), zx_utf8(r, ""), PASSWORD_REPLY_MAX)) {
      fail(r, state, "node");
    }
  }
  ZxValue result = operation(r, state, poll_logout, cancel_operation);
  r->roots = root.parent;
  return result;
}

static int capability_listed(ZxRuntime *r, ZxValue info, const char *name) {
  ZxValue list = zx_mesh_field(r, info, "capabilities");
  if (list.type != ZX_ARRAY) {
    return 0;
  }
  for (size_t i = 0; i < list.heap->length; i++) {
    if (zx_mesh_text_is(list.heap->items[i], name)) {
      return 1;
    }
  }
  return 0;
}

static ZxValue poll_capability(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)a;
  (void)n;
  ZxValue state = self.heap->items[0];
  ZxValue final = zx_mesh_field(r, state, "final");
  if (final.type != ZX_VOID) {
    return final;
  }
  ZxValue reply;
  int polled = poll_http(r, state, &reply);
  if (polled <= 0) {
    return polled ? zx_mesh_field(r, state, "final") : pending(r);
  }
  if (!status_is(r, reply, 200)) {
    return fail(r, state, "node");
  }
  ZxValue info = reply_object(r, reply);
  if (info.type != ZX_OBJECT) {
    return fail(r, state, "protocol");
  }
  const char *fields[] = {"state", "password"};
  ZxValue values[] = {zx_utf8(r, "ready"),
                      zx_boolean(capability_listed(r, info, "account-password-v1"))};
  return finish(r, state, zx_mesh_object(r, fields, values, 2));
}

static ZxValue start_capability(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                size_t n) {
  (void)self;
  if (n < 2) {
    return zx_void();
  }
  ZxValue state = new_state(r, a[0], a[1], "node");
  ZxRoots root = {r->roots, &state, 1};
  r->roots = &root;
  if (!zx_truth(zx_mesh_field(r, state, "origin"))) {
    fail(r, state, "origin");
  } else {
    ZxValue accept = header(r, "Accept", zx_utf8(r, "application/json"));
    if (!send(r, state, "GET", zx_utf8(r, "/api/v1/node"), zx_array(r, &accept, 1),
              zx_utf8(r, ""), NODE_REPLY_MAX)) {
      fail(r, state, "node");
    }
  }
  ZxValue result = operation(r, state, poll_capability, cancel_operation);
  r->roots = root.parent;
  return result;
}

static ZxValue check_password(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)r;
  (void)self;
  return zx_boolean(n && password_text(a[0]));
}

static ZxValue check_name(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return n ? password_name(r, a[0]) : zx_void();
}

static ZxValue proof_of(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {
  (void)self;
  return n ? password_proof(r, a[0]) : zx_void();
}

void zx_mesh_register_password(ZxRuntime *r) {
  zx_register_native(r, "mesh.passwordText", check_password);
  zx_register_native(r, "mesh.passwordName", check_name);
  zx_register_native(r, "mesh.passwordProof", proof_of);
  zx_register_native(r, "mesh.startPasswordVerify", start_verify);
  zx_register_native(r, "mesh.startPasswordEnroll", start_enroll);
  zx_register_native(r, "mesh.startPasswordChange", start_change);
  zx_register_native(r, "mesh.startLogout", start_logout);
  zx_register_native(r, "mesh.startNodeCapabilities", start_capability);
}
