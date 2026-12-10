#include "wire.h"
#include "ziran_crypto.h"
#include "zx/heap.h"
#include "zx/json.h"

enum {
  PUBLIC_BYTES = 1184,
  SECRET_BYTES = 2400,
  KEM_BYTES = 1088,
  KEY_BYTES = 32,
  NONCE_BYTES = 12,
  SEALED_BYTES = KEY_BYTES + 16,
  AAD_LIMIT = 512,
  ENVELOPE_LIMIT = 1048576
};

typedef struct {
  uint8_t recipient[PUBLIC_BYTES];
  char aad[AAD_LIMIT];
  size_t aad_size;
} EnvelopeContext;

static ZxValue byte_array(ZxRuntime *r, const uint8_t *bytes, size_t count) {
  ZxValue array = zx_heap_value(r, ZX_ARRAY, count);
  for (size_t i = 0; i < count; i++) {
    array.heap->items[i] = zx_number(bytes[i]);
  }
  return array;
}

static void wipe(ZxValue array) {
  if (array.type == ZX_ARRAY) {
    for (size_t i = 0; i < array.heap->length; i++) {
      array.heap->items[i] = zx_number(0);
    }
  }
}

static void clear_keys(ZxRuntime *r, ZxValue keys) {
  wipe(zx_mesh_field(r, keys, "secret_key"));
  wipe(zx_mesh_field(r, keys, "public_key"));
  zx_set(r, keys, zx_utf8(r, "public_key"), zx_array(r, NULL, 0));
  zx_set(r, keys, zx_utf8(r, "secret_key"), zx_array(r, NULL, 0));
}

static ZxValue encode_hex(ZxRuntime *r, ZxValue bytes) {
  return zx_call(r, zx_native(r, zx_utf8(r, "bytes.encodeHex")), &bytes, 1);
}

static ZxValue create_encryption_keys(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                      size_t n) {
  (void)self;
  if (!n) {
    return zx_void();
  }
  ZxValue keys = zx_call(r, zx_mesh_field(r, a[0], "keygen"), NULL, 0);
  if (keys.type == ZX_VOID) {
    return zx_void();
  }
  ZxValue pub = zx_mesh_field(r, keys, "public_key");
  ZxValue secret = zx_mesh_field(r, keys, "secret_key");
  if (!zx_mesh_read_bytes(pub, NULL, PUBLIC_BYTES) ||
      !zx_mesh_read_bytes(secret, NULL, SECRET_BYTES)) {
    clear_keys(r, keys);
    return zx_void();
  }
  return keys;
}

static ZxValue encryption_public_hex(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                     size_t n) {
  (void)self;
  return n ? encode_hex(r, zx_mesh_field(r, a[0], "public_key")) : zx_void();
}

static ZxValue clear_encryption_keys(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                     size_t n) {
  (void)self;
  if (n) {
    clear_keys(r, a[0]);
  }
  return zx_void();
}

static int context(ZxRuntime *r, ZxValue grant, ZxValue scope, EnvelopeContext *out) {
  static const char prefix[] =
      "daochi-collection-key-v1\nML-KEM-768\nChaCha20-Poly1305\n";
  ZxValue account = zx_mesh_field(r, grant, "account_id");
  ZxValue id = zx_mesh_field(r, grant, "grant_id");
  ZxValue node = zx_mesh_field(r, grant, "node_id");
  ZxValue app = zx_mesh_field(r, grant, "app_id");
  ZxValue collection = zx_mesh_field(r, scope, "collection");
  ZxValue key = zx_mesh_field(r, scope, "key_id");
  ZxValue recipient = zx_mesh_field(r, grant, "encryption_key");
  if (!zx_mesh_lower_hex(account, 64) || !zx_mesh_lower_hex(id, 32) ||
      !zx_mesh_lower_hex(node, 64) || !zx_mesh_identifier(app, 1, 64) ||
      !zx_mesh_collection(collection) || !zx_mesh_identifier(key, 8, 128) ||
      !zx_mesh_lower_hex(recipient, 2 * PUBLIC_BYTES)) {
    return 0;
  }
  const ZxValue bindings[] = {account, id, node, app, collection, key};
  size_t size = sizeof prefix - 1 + 64 + 1;
  for (size_t i = 0; i < sizeof bindings / sizeof bindings[0]; i++) {
    size += bindings[i].heap->length + 1;
  }
  if (size > sizeof out->aad ||
      !zx_hex_decode(recipient.heap->text, out->recipient, sizeof out->recipient)) {
    return 0;
  }
  uint8_t hash[32];
  ZxCryptoBytes public_key = {out->recipient, sizeof out->recipient};
  zx_crypto_digest(ZX_CRYPTO_SHA256, &public_key, 1, hash);
  memcpy(out->aad, prefix, sizeof prefix - 1);
  size_t at = sizeof prefix - 1;
  for (size_t i = 0; i < sizeof bindings / sizeof bindings[0]; i++) {
    const ZxHeap *part = bindings[i].heap;
    for (size_t j = 0; j < part->length; j++) {
      out->aad[at++] = (char)part->text[j];
    }
    out->aad[at++] = '\n';
  }
  zx_hex_encode(hash, out->aad + at, sizeof hash);
  out->aad[size - 1] = '\n';
  out->aad_size = size;
  return 1;
}

static ZxValue build_envelope_aad(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                  size_t n) {
  (void)self;
  EnvelopeContext envelope;
  return n >= 2 && context(r, a[0], a[1], &envelope)
             ? zx_utf8_bytes(r, envelope.aad, envelope.aad_size)
             : zx_void();
}

static int envelope_fields(ZxRuntime *r, ZxValue text, uint8_t kem[KEM_BYTES],
                           uint8_t nonce[NONCE_BYTES], uint8_t sealed[SEALED_BYTES]) {
  if (text.type != ZX_STRING || !text.heap->length ||
      text.heap->length > ENVELOPE_LIMIT || text.heap->text[0] != '{') {
    return 0;
  }
  ZxValue members =
      zx_call(r, zx_native(r, zx_utf8(r, "json.objectMembers")), &text, 1);
  if (members.type != ZX_ARRAY || members.heap->length != 4) {
    return 0;
  }
  const char *names[] = {"version", "kem_ciphertext", "nonce", "ciphertext"};
  ZxValue fields[4] = {zx_void(), zx_void(), zx_void(), zx_void()};
  for (size_t i = 0; i < 4; i++) {
    ZxValue row = members.heap->items[i];
    ZxValue name = zx_mesh_field(r, row, "name");
    size_t field = 0;
    while (field < 4 && !zx_mesh_text_is(name, names[field])) {
      field++;
    }
    if (field == 4 || fields[field].type != ZX_VOID) {
      return 0;
    }
    fields[field] = zx_mesh_field(r, row, "text");
  }
  if (!zx_mesh_text_is(fields[0], "1")) {
    return 0;
  }
  uint8_t *outputs[] = {kem, nonce, sealed};
  const size_t sizes[] = {KEM_BYTES, NONCE_BYTES, SEALED_BYTES};
  for (size_t i = 0; i < 3; i++) {
    ZxValue wire = fields[i + 1];
    if (wire.type != ZX_STRING || wire.heap->length < 2 || wire.heap->text[0] != '"') {
      return 0;
    }
    ZxValue hex = zx_json_parse(r, wire, 0);
    if (!zx_mesh_lower_hex(hex, sizes[i] * 2) ||
        !zx_hex_decode(hex.heap->text, outputs[i], sizes[i])) {
      return 0;
    }
  }
  return 1;
}

static ZxValue seal_collection_key(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                   size_t n) {
  (void)self;
  EnvelopeContext envelope;
  if (n < 5 || !zx_mesh_read_bytes(a[2], NULL, KEY_BYTES) ||
      !context(r, a[0], a[1], &envelope)) {
    return zx_void();
  }
  ZxValue pub = byte_array(r, envelope.recipient, sizeof envelope.recipient);
  ZxValue encapsulated = zx_call(r, zx_mesh_field(r, a[3], "encapsulate"), &pub, 1);
  if (encapsulated.type == ZX_VOID) {
    return zx_void();
  }
  ZxValue key = zx_mesh_field(r, encapsulated, "shared_secret");
  ZxValue ciphertext = zx_mesh_field(r, encapsulated, "ciphertext");
  if (!zx_mesh_read_bytes(ciphertext, NULL, KEM_BYTES) ||
      !zx_mesh_read_bytes(key, NULL, KEY_BYTES)) {
    wipe(key);
    return zx_void();
  }
  ZxValue roots[] = {encapsulated, zx_void()};
  ZxRoots root = {r->roots, roots, 2};
  r->roots = &root;
  ZxValue nonce_array = zx_call(r, a[4], NULL, 0);
  roots[1] = nonce_array;
  key = zx_mesh_field(r, encapsulated, "shared_secret");
  uint8_t secret[KEY_BYTES], plain[KEY_BYTES], nonce[NONCE_BYTES], sealed[SEALED_BYTES];
  int ok =
      zx_mesh_read_bytes(nonce_array, nonce, sizeof nonce) &&
      zx_mesh_read_bytes(key, secret, sizeof secret) &&
      zx_mesh_read_bytes(a[2], plain, sizeof plain) &&
      zx_crypto_seal(secret, (ZxCryptoBytes){nonce, sizeof nonce},
                     (ZxCryptoBytes){plain, sizeof plain},
                     (ZxCryptoBytes){(const uint8_t *)envelope.aad, envelope.aad_size},
                     sealed);
  zx_crypto_clear(secret, sizeof secret);
  zx_crypto_clear(plain, sizeof plain);
  wipe(key);
  ZxValue result = zx_void();
  if (ok) {
    char sealed_hex[2 * sizeof sealed];
    zx_hex_encode(sealed, sealed_hex, sizeof sealed);
    const char *names[] = {"version", "kem_ciphertext", "nonce", "ciphertext"};
    ZxValue fields[] = {zx_number(1), zx_void(), zx_void(), zx_void()};
    ZxRoots field_root = {r->roots, fields, 4};
    r->roots = &field_root;
    fields[1] = encode_hex(r, zx_mesh_field(r, encapsulated, "ciphertext"));
    fields[2] = encode_hex(r, nonce_array);
    fields[3] = zx_utf8_bytes(r, sealed_hex, sizeof sealed_hex);
    result = zx_json_stringify(r, zx_mesh_object(r, names, fields, 4));
    r->roots = field_root.parent;
  }
  r->roots = root.parent;
  return result;
}

static ZxValue open_collection_key(ZxRuntime *r, ZxValue self, const ZxValue *a,
                                   size_t n) {
  (void)self;
  if (n < 4) {
    return zx_void();
  }
  ZxValue key = zx_mesh_field(r, a[2], "secret_key");
  uint8_t public_bytes[PUBLIC_BYTES], kem[KEM_BYTES], nonce[NONCE_BYTES];
  uint8_t sealed[SEALED_BYTES], secret[KEY_BYTES], plain[KEY_BYTES];
  EnvelopeContext envelope;
  if (!zx_mesh_read_bytes(zx_mesh_field(r, a[2], "public_key"), public_bytes,
                          PUBLIC_BYTES) ||
      !zx_mesh_read_bytes(key, NULL, SECRET_BYTES) ||
      !context(r, a[0], a[1], &envelope) ||
      memcmp(public_bytes, envelope.recipient, PUBLIC_BYTES) ||
      !envelope_fields(r, zx_mesh_field(r, a[1], "key_envelope"), kem, nonce, sealed)) {
    return zx_void();
  }
  ZxValue inputs[] = {byte_array(r, kem, sizeof kem), key};
  ZxValue shared = zx_call(r, zx_mesh_field(r, a[3], "decapsulate"), inputs, 2);
  int ok =
      zx_mesh_read_bytes(shared, secret, sizeof secret) &&
      zx_crypto_open(secret, (ZxCryptoBytes){nonce, sizeof nonce},
                     (ZxCryptoBytes){sealed, sizeof sealed},
                     (ZxCryptoBytes){(const uint8_t *)envelope.aad, envelope.aad_size},
                     plain);
  wipe(shared);
  zx_crypto_clear(secret, sizeof secret);
  ZxValue result = ok ? byte_array(r, plain, sizeof plain) : zx_void();
  zx_crypto_clear(plain, sizeof plain);
  return result;
}

void zx_mesh_register_envelope(ZxRuntime *r) {
  zx_register_native(r, "mesh.createEncryptionKeys", create_encryption_keys);
  zx_register_native(r, "mesh.encryptionPublicHex", encryption_public_hex);
  zx_register_native(r, "mesh.clearEncryptionKeys", clear_encryption_keys);
  zx_register_native(r, "mesh.buildEnvelopeAAD", build_envelope_aad);
  zx_register_native(r, "mesh.sealCollectionKey", seal_collection_key);
  zx_register_native(r, "mesh.openCollectionKey", open_collection_key);
}
