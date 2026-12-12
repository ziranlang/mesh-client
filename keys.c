#include "wire.h"
#include "ziran_crypto.h"
#include <stdlib.h>

enum {
  HASH_HEX_SIZE = 64,
  PUBLIC_KEY_SIZE = MESH_MLDSA_PUBLIC_HEX / 2,
  PRIVATE_KEY_SIZE = MESH_MLDSA_PRIVATE_HEX / 2
};

ZxValue zx_mesh_key_id(ZxRuntime *r, ZxValue public_key) {
  if (public_key.type != ZX_STRING || public_key.heap->length != 2 * PUBLIC_KEY_SIZE) {
    return zx_void();
  }
  uint8_t bytes[PUBLIC_KEY_SIZE];
  if (!zx_hex_decode(public_key.heap->text, bytes, sizeof bytes)) {
    return zx_void();
  }
  ZxCryptoBytes input = {bytes, sizeof bytes};
  uint8_t digest[32];
  char hex[HASH_HEX_SIZE];
  zx_crypto_digest(ZX_CRYPTO_SHA256, &input, 1, digest);
  zx_hex_encode(digest, hex, sizeof digest);
  return zx_utf8_bytes(r, hex, sizeof hex);
}

static uint16_t fold_ascii(uint16_t c) {
  return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}

static int same_hex(ZxValue a, ZxValue b) {
  if (a.type != ZX_STRING || b.type != ZX_STRING || a.heap->length != b.heap->length) {
    return 0;
  }
  for (size_t i = 0; i < a.heap->length; i++) {
    if (fold_ascii(a.heap->text[i]) != fold_ascii(b.heap->text[i])) {
      return 0;
    }
  }
  return 1;
}

ZxValue zx_mesh_lowercase_key(ZxRuntime *r, ZxValue text) {
  if (text.type != ZX_STRING) {
    return zx_utf8(r, "");
  }
  size_t length = text.heap->length;
  uint16_t *units = malloc((length ? length : 1) * sizeof *units);
  if (!units) {
    zx_error("out of memory");
  }
  for (size_t i = 0; i < length; i++) {
    units[i] = zx_mesh_lower(text.heap->text[i]);
  }
  ZxValue value = zx_string(r, units, length);
  zx_crypto_clear(units, length * sizeof *units);
  free(units);
  return value;
}

static ZxValue key_object(ZxRuntime *r, ZxValue id, ZxValue pub, ZxValue priv) {
  const char *keys[] = {"accountId", "publicKey", "privateKey"};
  ZxValue values[] = {id, pub, priv};
  return zx_mesh_object(r, keys, values, 3);
}

static ZxValue call(ZxRuntime *r, ZxValue provider, const char *method,
                    const ZxValue *args, size_t count) {
  return zx_call(r, zx_mesh_field(r, provider, method), args, count);
}

static char *write_hex(char *out, ZxValue text) {
  for (size_t i = 0; i < text.heap->length; i++) {
    *out++ = (char)zx_mesh_lower(text.heap->text[i]);
  }
  return out;
}

static char *write_text(char *out, const char *text) {
  size_t length = strlen(text);
  memcpy(out, text, length);
  return out + length;
}

static ZxValue validate(ZxRuntime *r, ZxValue keys, ZxValue provider) {
  ZxValue public_key = zx_mesh_field(r, keys, "publicKey");
  ZxValue private_key = zx_mesh_field(r, keys, "privateKey");
  ZxValue original_id = zx_mesh_field(r, keys, "accountId");
  if (!zx_mesh_hex(original_id, HASH_HEX_SIZE) ||
      !zx_mesh_hex(private_key, PRIVATE_KEY_SIZE * 2)) {
    return zx_mesh_error(r, "key");
  }
  ZxValue id = zx_mesh_key_id(r, public_key);
  if (!same_hex(id, original_id)) {
    return zx_mesh_error(r, "key");
  }
  ZxValue kept[] = {keys, provider, id, zx_void()};
  ZxRoots roots = {r->roots, kept, sizeof kept / sizeof *kept};
  r->roots = &roots;
  ZxValue result = call(r, provider, "publicKey", &private_key, 1);
  if (!zx_truth(zx_mesh_field(r, result, "ok"))) {
    goto out;
  }
  public_key = zx_mesh_field(r, keys, "publicKey");
  if (!same_hex(zx_mesh_field(r, result, "publicKey"), public_key)) {
    result = zx_mesh_error(r, "key");
    goto out;
  }
  ZxValue text = zx_binary(r, 0, zx_utf8(r, "account-key-v1\n"), id);
  text = zx_binary(r, 0, text, zx_utf8(r, "\n"));
  text = zx_binary(r, 0, text, zx_mesh_lowercase_key(r, public_key));
  kept[3] = zx_binary(r, 0, text, zx_utf8(r, "\n"));
  ZxValue sign_args[] = {zx_mesh_field(r, keys, "privateKey"), kept[3]};
  result = call(r, provider, "sign", sign_args, 2);
  if (!zx_truth(zx_mesh_field(r, result, "ok"))) {
    goto out;
  }
  ZxValue verify_args[] = {zx_mesh_field(r, keys, "publicKey"), kept[3],
                           zx_mesh_field(r, result, "signature")};
  result = call(r, provider, "verify", verify_args, 3);
  if (!zx_truth(zx_mesh_field(r, result, "ok"))) {
    goto out;
  }
  if (zx_truth(zx_mesh_field(r, result, "valid"))) {
    ZxValue normalized =
        key_object(r, id, zx_mesh_lowercase_key(r, zx_mesh_field(r, keys, "publicKey")),
                   zx_mesh_lowercase_key(r, zx_mesh_field(r, keys, "privateKey")));
    result = zx_mesh_result(r, 1, "keys", normalized);
  } else {
    result = zx_mesh_error(r, "key");
  }
out:
  r->roots = roots.parent;
  return result;
}

static ZxValue public_id(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)self;
  return n ? zx_mesh_key_id(r, args[0]) : zx_void();
}

static ZxValue check_keys(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)self;
  return n >= 2 ? validate(r, args[0], args[1]) : zx_mesh_error(r, "key");
}

static ZxValue create_keys(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)self;
  if (!n) {
    return zx_mesh_error(r, "key");
  }
  ZxValue result = call(r, args[0], "generate", NULL, 0);
  if (!zx_truth(zx_mesh_field(r, result, "ok"))) {
    return result;
  }
  ZxValue keys = zx_mesh_field(r, result, "keys");
  ZxValue pub = zx_mesh_field(r, keys, "publicKey");
  ZxValue id = zx_mesh_key_id(r, pub);
  if (id.type == ZX_VOID) {
    return zx_mesh_error(r, "key");
  }
  return validate(r, key_object(r, id, pub, zx_mesh_field(r, keys, "privateKey")),
                  args[0]);
}

int zx_mesh_usable_document(ZxRuntime *r, ZxValue text) {
  if (text.type != ZX_STRING || text.heap->length >= 8200) {
    return 0;
  }
  size_t length;
  char *bytes = zx_to_utf8_bytes(r, text, &length);
  int ok = length < 8200 && !memchr(bytes, 0, length);
  zx_crypto_clear(bytes, length);
  free(bytes);
  return ok;
}

ZxValue zx_mesh_read_keys(ZxRuntime *r, ZxValue input, ZxValue provider) {
  if (!zx_mesh_usable_document(r, input)) {
    return zx_mesh_error(r, "format");
  }
  const uint16_t *text = input.heap->text;
  size_t length = input.heap->length, at = length && text[0] == 0xfeff;
  const char *labels[] = {"account-key-v1", "algorithm=ML-DSA-44",
                          "public_id=", "public_key=", "private_key="};
  ZxValue fields[3];
  for (size_t line = 0; line < 5; line++) {
    const uint16_t *start = text + at;
    size_t end = at;
    while (end < length && text[end] != '\n') {
      end++;
    }
    size_t size = end - at;
    if (size && text[end - 1] == '\r') {
      size--;
    }
    size_t label_size = strlen(labels[line]);
    if (!zx_mesh_match(start, size, labels[line]) || (line < 2 && size != label_size) ||
        (line < 4 && end == length) || (line == 4 && end + 1 < length)) {
      return zx_mesh_error(r, "format");
    }
    if (line >= 2) {
      fields[line - 2] = zx_string(r, start + label_size, size - label_size);
    }
    at = end + 1;
  }
  return validate(r, key_object(r, fields[0], fields[1], fields[2]), provider);
}

ZxValue zx_mesh_write_keys(ZxRuntime *r, ZxValue keys) {
  ZxValue public_key = zx_mesh_field(r, keys, "publicKey");
  ZxValue private_key = zx_mesh_field(r, keys, "privateKey");
  ZxValue id = zx_mesh_key_id(r, public_key);
  if (!same_hex(id, zx_mesh_field(r, keys, "accountId")) ||
      !zx_mesh_hex(private_key, PRIVATE_KEY_SIZE * 2)) {
    return zx_void();
  }
  static const char prefix[] = "account-key-v1\nalgorithm=ML-DSA-44\npublic_id=";
  static const char pub_label[] = "\npublic_key=";
  static const char priv_label[] = "\nprivate_key=";
  char text[sizeof prefix - 1 + HASH_HEX_SIZE + sizeof pub_label - 1 +
            PUBLIC_KEY_SIZE * 2 + sizeof priv_label - 1 + PRIVATE_KEY_SIZE * 2 + 1];
  char *at = write_text(text, prefix);
  at = write_hex(at, id);
  at = write_text(at, pub_label);
  at = write_hex(at, public_key);
  at = write_text(at, priv_label);
  at = write_hex(at, private_key);
  *at++ = '\n';
  ZxValue result = zx_utf8_bytes(r, text, (size_t)(at - text));
  zx_crypto_clear(text, sizeof text);
  return result;
}

static ZxValue read_keys(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)self;
  return n >= 2 ? zx_mesh_read_keys(r, args[0], args[1]) : zx_mesh_error(r, "format");
}

static ZxValue write_keys(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  (void)self;
  return n ? zx_mesh_write_keys(r, args[0]) : zx_void();
}

static ZxValue sign_account(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t n) {
  ZxValue *captured = self.heap->items;
  ZxValue input[] = {captured[0], n ? args[0] : zx_void()};
  ZxValue value = zx_call(r, captured[1], input, 2);
  return zx_truth(zx_mesh_field(r, value, "ok")) ? zx_mesh_field(r, value, "signature")
                                                 : zx_void();
}

ZxValue zx_mesh_account_signer(ZxRuntime *r, ZxValue self, const ZxValue *args,
                               size_t n) {
  (void)self;
  if (n < 2) {
    return zx_void();
  }
  ZxValue captured[] = {zx_mesh_field(r, args[0], "privateKey"),
                        zx_mesh_field(r, args[1], "sign")};
  return zx_native_closure(r, sign_account, captured, 2);
}

void zx_mesh_register_keys(ZxRuntime *r) {
  zx_register_native(r, "mesh.publicId", public_id);
  zx_register_native(r, "mesh.validateKeys", check_keys);
  zx_register_native(r, "mesh.createKeys", create_keys);
  zx_register_native(r, "mesh.readKeys", read_keys);
  zx_register_native(r, "mesh.writeKeys", write_keys);
  zx_register_native(r, "mesh.accountSigner", zx_mesh_account_signer);
}
