#include "wire.h"
#include "ziran_crypto.h"
#include "../text/ziran_text.h"

#include <stdlib.h>

static const char context_label[] = "self_context=";
static const char backup_prefix[] =
    "waozi-account-backup-v3\nalgorithm=ML-DSA-44\nkdf=Argon2id\n"
    "memory_kib=65536\npasses=3\nlanes=1\nsalt=";
static const char nonce_label[] = "\nnonce=";
static const char ciphertext_label[] = "\nciphertext=";

enum {
  CONTEXT_MAX = 127,
  DOCUMENT_MAX = 8199,
  BACKUP_MAX = 17000,
  SALT_HEX = 32,
  NONCE_HEX = 24,
  TAG_SIZE = 16,
  PREFIX_SIZE = sizeof backup_prefix - 1,
  NONCE_AT = PREFIX_SIZE + SALT_HEX + sizeof nonce_label - 1,
  AUTH_SIZE = NONCE_AT + NONCE_HEX,
  CIPHERTEXT_AT = AUTH_SIZE + sizeof ciphertext_label - 1
};

static char *encode_context(ZxRuntime *r, ZxValue context, size_t *size) {
  if (context.type != ZX_STRING || context.heap->length > CONTEXT_MAX) {
    return NULL;
  }
  const uint16_t *text = context.heap->text;
  size_t length = context.heap->length;
  for (size_t i = 0; i < length; i++) {
    uint16_t c = text[i];
    if (c < 32 || c == 127 || (c >= 0xdc00 && c <= 0xdfff)) {
      return NULL;
    }
    if (c >= 0xd800 && c <= 0xdbff) {
      if (++i >= length || text[i] < 0xdc00 || text[i] > 0xdfff) {
        return NULL;
      }
    }
  }
  char *bytes = zx_to_utf8_bytes(r, context, size);
  if (*size > CONTEXT_MAX) {
    free(bytes);
    return NULL;
  }
  return bytes;
}

ZxValue zx_mesh_write_recovery(ZxRuntime *r, ZxValue recovery) {
  size_t context_size;
  char *context =
      encode_context(r, zx_mesh_field(r, recovery, "context"), &context_size);
  if (!context) {
    return zx_void();
  }
  ZxValue text = zx_mesh_write_keys(r, zx_mesh_field(r, recovery, "keys"));
  if (text.type == ZX_STRING && context_size) {
    char suffix[sizeof context_label - 1 + CONTEXT_MAX * 2 + 1];
    size_t start = sizeof context_label - 1;
    memcpy(suffix, context_label, start);
    zx_hex_encode((const uint8_t *)context, suffix + start, context_size);
    size_t end = start + context_size * 2;
    suffix[end++] = '\n';
    text = zx_binary(r, 0, text, zx_utf8_bytes(r, suffix, end));
  }
  zx_crypto_clear(context, context_size);
  free(context);
  return text;
}

static ZxValue decoded_context(ZxRuntime *r, const uint16_t *hex, size_t size) {
  if (size && hex[size - 1] == '\n') {
    size--;
  }
  if (size && hex[size - 1] == '\r') {
    size--;
  }
  uint8_t bytes[CONTEXT_MAX];
  size_t length = size / 2;
  if (!size || size % 2 || length > sizeof bytes ||
      !zx_hex_decode(hex, bytes, length) || !zx_text_utf8_valid(bytes, length)) {
    return zx_void();
  }
  ZxValue context = zx_utf8_bytes(r, (const char *)bytes, length);
  char *checked = encode_context(r, context, &length);
  if (!checked) {
    return zx_void();
  }
  free(checked);
  return context;
}

ZxValue zx_mesh_read_recovery(ZxRuntime *r, ZxValue input, ZxValue provider) {
  if (!zx_mesh_usable_document(r, input)) {
    return zx_mesh_error(r, "format");
  }
  const uint16_t *text = input.heap->text;
  size_t size = input.heap->length;
  size_t label_size = sizeof context_label - 1;
  ZxValue context = zx_utf8(r, "");
  for (size_t at = 0; at + label_size <= size; at++) {
    if (!zx_mesh_match(text + at, size - at, context_label)) {
      continue;
    }
    if (!at || text[at - 1] != '\n') {
      return zx_mesh_error(r, "format");
    }
    context = decoded_context(r, text + at + label_size, size - at - label_size);
    if (context.type == ZX_VOID) {
      return zx_mesh_error(r, "format");
    }
    input = zx_string(r, text, at);
    break;
  }
  ZxRoots roots = {r->roots, &context, 1};
  r->roots = &roots;
  ZxValue parsed = zx_mesh_read_keys(r, input, provider);
  r->roots = roots.parent;
  if (!zx_truth(zx_mesh_field(r, parsed, "ok"))) {
    return parsed;
  }
  const char *fields[] = {"keys", "context"};
  ZxValue values[] = {zx_mesh_field(r, parsed, "keys"), context};
  return zx_mesh_result(r, 1, "recovery", zx_mesh_object(r, fields, values, 2));
}

ZxValue zx_mesh_parse_backup(ZxRuntime *r, ZxValue input) {
  if (input.type != ZX_STRING || input.heap->length > BACKUP_MAX) {
    return zx_void();
  }
  size_t size = input.heap->length;
  const uint16_t *text = input.heap->text;
  for (size_t i = 0; i < size; i++) {
    if (!text[i]) {
      return zx_void();
    }
  }
  if (size && text[0] == 0xfeff) {
    text++;
    size--;
  }
  while (size && text[size - 1] <= 32) {
    size--;
  }
  if (size <= CIPHERTEXT_AT + 2 * TAG_SIZE) {
    return zx_void();
  }
  size_t cipher_size = size - CIPHERTEXT_AT;
  if (cipher_size >= 16400 || cipher_size % 2 ||
      !zx_mesh_match(text, size, backup_prefix) ||
      !zx_mesh_match(text + PREFIX_SIZE + SALT_HEX, size - PREFIX_SIZE - SALT_HEX,
                     nonce_label) ||
      !zx_mesh_match(text + AUTH_SIZE, size - AUTH_SIZE, ciphertext_label) ||
      !zx_hex_valid(text + PREFIX_SIZE, SALT_HEX) ||
      !zx_hex_valid(text + NONCE_AT, NONCE_HEX) ||
      !zx_hex_valid(text + CIPHERTEXT_AT, cipher_size)) {
    return zx_void();
  }
  const char *keys[] = {"salt", "nonce", "ciphertext", "authenticated"};
  ZxValue values[] = {zx_string(r, text + PREFIX_SIZE, SALT_HEX),
                      zx_string(r, text + NONCE_AT, NONCE_HEX),
                      zx_string(r, text + CIPHERTEXT_AT, cipher_size),
                      zx_string(r, text, AUTH_SIZE)};
  return zx_mesh_object(r, keys, values, 4);
}

static ZxValue hex_value(ZxRuntime *r, const uint8_t bytes[32]) {
  char text[64];
  zx_hex_encode(bytes, text, 32);
  ZxValue value = zx_utf8_bytes(r, text, sizeof text);
  zx_crypto_clear(text, sizeof text);
  return value;
}

ZxValue zx_mesh_recovery_keys(ZxRuntime *r, ZxValue material) {
  uint8_t bytes[64];
  if (!zx_mesh_read_bytes(material, bytes, sizeof bytes)) {
    zx_crypto_clear(bytes, sizeof bytes);
    return zx_void();
  }
  static const char label[] = "waozi-account-backup-login-v3\n";
  ZxCryptoBytes input[] = {{(const uint8_t *)label, sizeof label - 1},
                           {bytes + 32, 32}};
  uint8_t proof[32], verifier[32];
  zx_crypto_digest(ZX_CRYPTO_SHA256, input, 2, proof);
  ZxCryptoBytes proof_bytes = {proof, sizeof proof};
  zx_crypto_digest(ZX_CRYPTO_SHA256, &proof_bytes, 1, verifier);
  const char *keys[] = {"seal", "proof", "verifier"};
  ZxValue values[] = {zx_array(r, material.heap->items, 32), hex_value(r, proof),
                      hex_value(r, verifier)};
  zx_crypto_clear(bytes, sizeof bytes);
  zx_crypto_clear(proof, sizeof proof);
  zx_crypto_clear(verifier, sizeof verifier);
  return zx_mesh_object(r, keys, values, 3);
}

ZxValue zx_mesh_seal_backup(ZxRuntime *r, ZxValue recovery, ZxValue derived,
                            ZxValue salt, ZxValue nonce) {
  if (!zx_mesh_hex(salt, SALT_HEX) || !zx_mesh_hex(nonce, NONCE_HEX)) {
    return zx_void();
  }
  ZxValue document = zx_mesh_write_recovery(r, recovery);
  if (document.type != ZX_STRING) {
    return zx_void();
  }
  uint8_t key[32], iv[NONCE_HEX / 2];
  if (!zx_mesh_read_bytes(zx_mesh_field(r, derived, "seal"), key, sizeof key)) {
    zx_crypto_clear(key, sizeof key);
    return zx_void();
  }
  zx_hex_decode(nonce.heap->text, iv, sizeof iv);
  char header[CIPHERTEXT_AT];
  memcpy(header, backup_prefix, PREFIX_SIZE);
  for (size_t i = 0; i < SALT_HEX; i++) {
    header[PREFIX_SIZE + i] = (char)salt.heap->text[i];
  }
  memcpy(header + PREFIX_SIZE + SALT_HEX, nonce_label, sizeof nonce_label - 1);
  for (size_t i = 0; i < NONCE_HEX; i++) {
    header[NONCE_AT + i] = (char)nonce.heap->text[i];
  }
  memcpy(header + AUTH_SIZE, ciphertext_label, sizeof ciphertext_label - 1);
  size_t size;
  char *bytes = zx_to_utf8_bytes(r, document, &size);
  ZxCryptoBytes plain = {(const uint8_t *)bytes, size}, nonce_bytes = {iv, sizeof iv},
                aad = {(const uint8_t *)header, AUTH_SIZE};
  uint8_t sealed[DOCUMENT_MAX + TAG_SIZE];
  ZxValue result = zx_void();
  if (size <= DOCUMENT_MAX && zx_crypto_seal(key, nonce_bytes, plain, aad, sealed)) {
    char output[CIPHERTEXT_AT + 2 * (DOCUMENT_MAX + TAG_SIZE)];
    memcpy(output, header, CIPHERTEXT_AT);
    zx_hex_encode(sealed, output + CIPHERTEXT_AT, size + TAG_SIZE);
    result = zx_utf8_bytes(r, output, CIPHERTEXT_AT + 2 * (size + TAG_SIZE));
  }
  zx_crypto_clear(key, sizeof key);
  zx_crypto_clear(bytes, size);
  free(bytes);
  return result;
}

static int same_text(ZxValue a, ZxValue b) {
  return a.type == ZX_STRING && b.type == ZX_STRING &&
         a.heap->length == b.heap->length &&
         !memcmp(a.heap->text, b.heap->text, a.heap->length * sizeof *a.heap->text);
}

ZxValue zx_mesh_open_backup(ZxRuntime *r, ZxValue backup, ZxValue derived,
                            ZxValue provider) {
  ZxValue auth = zx_mesh_field(r, backup, "authenticated");
  ZxValue ciphertext = zx_mesh_field(r, backup, "ciphertext");
  ZxValue nonce = zx_mesh_field(r, backup, "nonce");
  if (auth.type != ZX_STRING || ciphertext.type != ZX_STRING ||
      auth.heap->length > BACKUP_MAX || ciphertext.heap->length >= 16400) {
    return zx_mesh_error(r, "format");
  }
  ZxValue wire = zx_binary(r, 0, auth, zx_utf8(r, ciphertext_label));
  ZxValue checked = zx_mesh_parse_backup(r, zx_binary(r, 0, wire, ciphertext));
  if (checked.type != ZX_OBJECT ||
      !same_text(nonce, zx_mesh_field(r, checked, "nonce")) ||
      !same_text(zx_mesh_field(r, backup, "salt"), zx_mesh_field(r, checked, "salt"))) {
    return zx_mesh_error(r, "format");
  }
  size_t cipher_size = ciphertext.heap->length;
  uint8_t sealed[8199], iv[NONCE_HEX / 2], key[32];
  if (cipher_size % 2 ||
      !zx_hex_decode(ciphertext.heap->text, sealed, cipher_size / 2)) {
    return zx_mesh_error(r, "format");
  }
  if (!zx_mesh_read_bytes(zx_mesh_field(r, derived, "seal"), key, sizeof key)) {
    zx_crypto_clear(key, sizeof key);
    return zx_mesh_error(r, "password");
  }
  zx_hex_decode(nonce.heap->text, iv, sizeof iv);
  size_t auth_size;
  char *authenticated = zx_to_utf8_bytes(r, auth, &auth_size);
  ZxCryptoBytes aad = {(const uint8_t *)authenticated, auth_size},
                nonce_bytes = {iv, sizeof iv}, input = {sealed, cipher_size / 2};
  uint8_t plain[sizeof sealed];
  int ok = zx_crypto_open(key, nonce_bytes, input, aad, plain);
  free(authenticated);
  zx_crypto_clear(key, sizeof key);
  size_t plain_size = ok ? input.size - TAG_SIZE : 0;
  ZxValue text = zx_void();
  if (ok && plain_size <= DOCUMENT_MAX && !memchr(plain, 0, plain_size) &&
      zx_text_utf8_valid(plain, plain_size)) {
    text = zx_utf8_bytes(r, (const char *)plain, plain_size);
  }
  zx_crypto_clear(plain, plain_size);
  if (!ok) {
    return zx_mesh_error(r, "password");
  }
  return text.type == ZX_STRING ? zx_mesh_read_recovery(r, text, provider)
                                : zx_mesh_error(r, "format");
}

#define BACKUP_BINDING(name, arity, on_error, expression)                              \
  static ZxValue name(ZxRuntime *r, ZxValue self, const ZxValue *a, size_t n) {        \
    (void)self;                                                                        \
    return n >= arity ? expression : on_error;                                         \
  }

BACKUP_BINDING(read_recovery, 2, zx_mesh_error(r, "format"),
               zx_mesh_read_recovery(r, a[0], a[1]))
BACKUP_BINDING(write_recovery, 1, zx_void(), zx_mesh_write_recovery(r, a[0]))
BACKUP_BINDING(parse, 1, zx_void(), zx_mesh_parse_backup(r, a[0]))
BACKUP_BINDING(derive, 1, zx_void(), zx_mesh_recovery_keys(r, a[0]))
BACKUP_BINDING(seal, 4, zx_void(), zx_mesh_seal_backup(r, a[0], a[1], a[2], a[3]))
BACKUP_BINDING(open_sealed, 3, zx_mesh_error(r, "format"),
               zx_mesh_open_backup(r, a[0], a[1], a[2]))

void zx_mesh_register_backup(ZxRuntime *r) {
  zx_register_native(r, "mesh.readRecovery", read_recovery);
  zx_register_native(r, "mesh.writeRecovery", write_recovery);
  zx_register_native(r, "mesh.parseBackup", parse);
  zx_register_native(r, "mesh.recoveryKeys", derive);
  zx_register_native(r, "mesh.sealBackup", seal);
  zx_register_native(r, "mesh.openBackup", open_sealed);
}
