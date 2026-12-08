// Released envelope for approved collection keys: an ML-KEM-768 encapsulation
// of the collection key under the grant recipient, sealed with
// ChaCha20-Poly1305 over the grant-bound AAD, ported from the released Mesh
// client (git.waozi.xyz/ziranlang/mesh-client 490dd30: envelope.zi). Legacy
// daochi-* protocol constants below are released bytes; keep them unchanged.
// Importing this module binds no host: the ML-KEM-768 provider and the nonce
// random source are injected.
import { validBytes } from "../bytes/array";
import { decodeHex, encodeHex, isHex } from "../bytes/hex";
import { open as aeadOpen, seal as aeadSeal } from "../crypto/chacha20-poly1305";
import { digestSha256 } from "../crypto/sha256";
import { objectMembers } from "../json/members";
import { parseJson } from "ziran";
import { encodeUtf8 } from "../text/utf8";
import {
  collection,
  identifier,
  lowerHex,
  namespace,
  wholeJson
} from "./authorization";
import type { Grant, GrantScope } from "./authorization";

// The original oqs ML-KEM-768 contract over number[] bytes.
export interface MlKem768Keys {
  public_key: number[];
  secret_key: number[];
}

export interface MlKem768Encapsulation {
  ciphertext: number[];
  shared_secret: number[];
}

export interface MlKem768Provider {
  keygen: () => MlKem768Keys | undefined;
  encapsulate: (publicKey: number[]) => MlKem768Encapsulation | undefined;
  decapsulate: (ciphertext: number[], secretKey: number[]) => number[] | undefined;
}

export interface EncryptionKeys {
  public_key: number[];
  secret_key: number[];
}

function wipe(bytes: number[]): void {
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = 0;
  }
}
// Clear the supplied key material when the provider rejects generation.
export function createEncryptionKeys(
  kem: MlKem768Provider
): EncryptionKeys | undefined {
  const keys = kem.keygen();
  if (keys === undefined) {
    return undefined;
  }
  if (
    keys.public_key.length !== 1184 ||
    keys.secret_key.length !== 2400 ||
    !validBytes(keys.public_key) ||
    !validBytes(keys.secret_key)
  ) {
    clearEncryptionKeys(keys);
    return undefined;
  }
  return { public_key: keys.public_key, secret_key: keys.secret_key };
}
// The original EncryptionPublicHex: 1184 bytes become 2368 hex digits.
export function encryptionPublicHex(keys: EncryptionKeys): string {
  return encodeHex(keys.public_key);
}
// The original ClearEncryptionKeys: the whole pair returns to zeros.
export function clearEncryptionKeys(keys: EncryptionKeys): void {
  wipe(keys.secret_key);
  wipe(keys.public_key);
  keys.public_key = [];
  keys.secret_key = [];
}

function memberStringValue(value: string): string | undefined {
  if (value.charAt(0) !== '"' || value.length < 2) {
    return undefined;
  }
  const decoded = parseJson(value);
  if (!decoded.ok || typeof decoded.value !== "string") {
    return undefined;
  }
  return decoded.value;
}

function envelopeFields(json: string): string[] | undefined {
  const names = ["version", "kem_ciphertext", "nonce", "ciphertext"];
  const members = objectMembers(json);
  if (members === undefined) {
    return undefined;
  }
  const values: string[] = [];
  for (let i = 0; i < names.length; i++) {
    values.push("");
  }
  const seen: boolean[] = [];
  for (let i = 0; i < names.length; i++) {
    seen.push(false);
  }
  for (let i = 0; i < members.length; i++) {
    let selected = -1;
    for (let j = 0; j < names.length; j++) {
      if (members[i].name === names[j]) {
        selected = j;
      }
    }
    if (selected < 0 || seen[selected]) {
      return undefined;
    }
    seen[selected] = true;
    values[selected] = members[i].text;
  }
  for (let i = 0; i < names.length; i++) {
    if (!seen[i]) {
      return undefined;
    }
  }
  return values;
}
// The original ReadInteger: digits only, capped at 2^53-1.
function memberInteger(value: string): number | undefined {
  if (!value.length) {
    return undefined;
  }
  let result = 0;
  for (let i = 0; i < value.length; i++) {
    const digit = value.charCodeAt(i) - 48;
    if (digit < 0 || digit > 9 || result > (9007199254740991 - digit) / 10) {
      return undefined;
    }
    result = result * 10 + digit;
  }
  return result;
}
// The original BuildEnvelopeAAD: every grant binding line, capped at 512 bytes.
export function buildEnvelopeAAD(grant: Grant, scope: GrantScope): string | undefined {
  if (
    !lowerHex(grant.account_id, 64) ||
    !lowerHex(grant.grant_id, 32) ||
    !lowerHex(grant.node_id, 64) ||
    !namespace(grant.app_id) ||
    !collection(scope.collection) ||
    !identifier(scope.key_id, 8, 128) ||
    !lowerHex(grant.encryption_key, 2368)
  ) {
    return undefined;
  }
  const public_key = decodeHex(grant.encryption_key);
  if (public_key === undefined || public_key.length !== 1184) {
    return undefined;
  }
  const recipient_hash = digestSha256(public_key);
  if (recipient_hash === undefined) {
    return undefined;
  }
  const aad =
    "daochi-collection-key-v1\nML-KEM-768\nChaCha20-Poly1305\n" +
    grant.account_id +
    "\n" +
    grant.grant_id +
    "\n" +
    grant.node_id +
    "\n" +
    grant.app_id +
    "\n" +
    scope.collection +
    "\n" +
    scope.key_id +
    "\n" +
    encodeHex(recipient_hash) +
    "\n";
  return aad.length > 512 ? undefined : aad;
}
// The original SealCollectionKey: one fresh 12-byte nonce from the injected
// random source, the shared secret wiped on every path.
export function sealCollectionKey(
  grant: Grant,
  scope: GrantScope,
  collection_key: number[],
  kem: MlKem768Provider,
  random: () => number[] | undefined
): string | undefined {
  if (collection_key.length !== 32 || !validBytes(collection_key)) {
    return undefined;
  }
  const aad = buildEnvelopeAAD(grant, scope);
  if (aad === undefined) {
    return undefined;
  }
  const public_key = decodeHex(grant.encryption_key);
  if (public_key === undefined || public_key.length !== 1184) {
    return undefined;
  }
  const encapsulated = kem.encapsulate(public_key);
  if (encapsulated === undefined) {
    return undefined;
  }
  if (
    encapsulated.ciphertext.length !== 1088 ||
    encapsulated.shared_secret.length !== 32 ||
    !validBytes(encapsulated.ciphertext) ||
    !validBytes(encapsulated.shared_secret)
  ) {
    wipe(encapsulated.shared_secret);
    return undefined;
  }
  const nonce = random();
  if (nonce === undefined || nonce.length !== 12 || !validBytes(nonce)) {
    wipe(encapsulated.shared_secret);
    return undefined;
  }
  const sealed = aeadSeal(
    encapsulated.shared_secret,
    nonce,
    collection_key,
    encodeUtf8(aad)
  );
  wipe(encapsulated.shared_secret);
  if (sealed === undefined || sealed.length !== 48) {
    return undefined;
  }
  return (
    '{"version":1,"kem_ciphertext":' +
    JSON.stringify(encodeHex(encapsulated.ciphertext)) +
    ',"nonce":' +
    JSON.stringify(encodeHex(nonce)) +
    ',"ciphertext":' +
    JSON.stringify(encodeHex(sealed)) +
    "}"
  );
}
// The original OpenCollectionKey: the caller's own key pair must match the
// grant recipient. The envelope JSON is strict and the ephemeral shared secret
// is overwritten before returning.
export function openCollectionKey(
  grant: Grant,
  scope: GrantScope,
  keys: EncryptionKeys,
  kem: MlKem768Provider
): number[] | undefined {
  if (!wholeJson(scope.key_envelope)) {
    return undefined;
  }
  if (
    keys.public_key.length !== 1184 ||
    keys.secret_key.length !== 2400 ||
    !validBytes(keys.public_key) ||
    !validBytes(keys.secret_key) ||
    encryptionPublicHex(keys) !== grant.encryption_key
  ) {
    return undefined;
  }
  const fields = envelopeFields(scope.key_envelope);
  if (fields === undefined) {
    return undefined;
  }
  const version = memberInteger(fields[0]);
  if (version === undefined || version !== 1) {
    return undefined;
  }
  const kem_hex = memberStringValue(fields[1]),
    nonce_hex = memberStringValue(fields[2]),
    ciphertext_hex = memberStringValue(fields[3]);
  if (
    kem_hex === undefined ||
    nonce_hex === undefined ||
    ciphertext_hex === undefined
  ) {
    return undefined;
  }
  if (!isHex(kem_hex, 2176) || !isHex(nonce_hex, 24) || !isHex(ciphertext_hex, 96)) {
    return undefined;
  }
  if (
    !lowerHex(kem_hex, 2176) ||
    !lowerHex(nonce_hex, 24) ||
    !lowerHex(ciphertext_hex, 96)
  ) {
    return undefined;
  }
  const aad = buildEnvelopeAAD(grant, scope);
  if (aad === undefined) {
    return undefined;
  }
  const kem_ciphertext = decodeHex(kem_hex),
    nonce = decodeHex(nonce_hex),
    sealed = decodeHex(ciphertext_hex);
  if (kem_ciphertext === undefined || nonce === undefined || sealed === undefined) {
    return undefined;
  }
  const shared_secret = kem.decapsulate(kem_ciphertext, keys.secret_key);
  if (shared_secret === undefined) {
    return undefined;
  }
  if (shared_secret.length !== 32 || !validBytes(shared_secret)) {
    wipe(shared_secret);
    return undefined;
  }
  const opened = aeadOpen(shared_secret, nonce, sealed, encodeUtf8(aad));
  wipe(shared_secret);
  if (opened === undefined || opened.length !== 32) {
    return undefined;
  }
  return opened;
}
