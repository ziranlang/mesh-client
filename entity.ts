// Released Entity v1 codecs. Legacy daochi-* strings are protocol bytes.
import { parseJson } from "ziran";
import { validBytes } from "../bytes/array";
import { encodeHex } from "../bytes/hex";
import { encodeBase64Url, decodeBase64Url } from "../bytes/base64url";
import { encodeUtf8 } from "../text/utf8";
import { hmacSha256 } from "../crypto/hmac";
import { digestSha256 } from "../crypto/sha256";
import { seal as sealChunk, open as openChunk } from "../crypto/chacha20-poly1305";
import { open as openRecord } from "../crypto/xchacha20-poly1305";
import { objectMembers, memberText } from "../json/members";
import type { JsonMember } from "../json/members";
import { recordAAD, sealRecordV1 } from "./record";

export const entityKeyBytes = 32;
export const entityRecordKeyId = "entity-v1";
export const entityKindMaximum = 48;
export const entityHashHexBytes = 64;
export const entityRecordApp = "entity";
export const entityRecordSchemaMaximum = 128;
export const entityRecordIdMaximum = 128;
export const entityRecordNonceBytes = 24;
export const entityChunkBytes = 8388608;
export const entityChunkMaximum = 1000000;
export const entityRecordTextMaximum = 262144;
export const entityRecordPlainMaximum = 146432;

export interface EntityRecordMetadata {
  account_id: string;
  kind: string;
  id: string;
  schema: string;
}

export interface OpenedEntityRecord {
  schema: string;
  plaintext: number[];
}

export function entityKindValid(kind: string): boolean {
  if (!kind.length || kind.length > entityKindMaximum) {
    return false;
  }
  for (let i = 0; i < kind.length; i++) {
    const c = kind.charCodeAt(i);
    if (!((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 45)) {
      return false;
    }
  }
  return true;
}

function hashValid(hash: string): boolean {
  if (hash.length !== entityHashHexBytes) {
    return false;
  }
  for (let i = 0; i < hash.length; i++) {
    const c = hash.charCodeAt(i);
    if (!((c >= 97 && c <= 102) || (c >= 48 && c <= 57))) {
      return false;
    }
  }
  return true;
}

function plain(value: string, maximum: number): boolean {
  if (!value.length || value.length > maximum) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (!(
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 45 ||
      c === 46 ||
      c === 58 ||
      c === 95
    )) {
      return false;
    }
  }
  return true;
}

function indexValid(index: number): boolean {
  return Math.floor(index) === index && index >= 0 && index < entityChunkMaximum;
}

export function entityRecordKey(
  privateKey: number[],
  kind: string
): number[] | undefined {
  if (!privateKey.length || !entityKindValid(kind)) {
    return undefined;
  }
  return hmacSha256(privateKey, encodeUtf8("daochi-entity-v1/records/" + kind));
}

export function entityBlobKey(
  privateKey: number[],
  kind: string,
  hash: string
): number[] | undefined {
  if (!privateKey.length || !entityKindValid(kind) || !hashValid(hash)) {
    return undefined;
  }
  const base = hmacSha256(privateKey, encodeUtf8("daochi-entity-v1/blobs/" + kind));
  return base === undefined ? undefined : hmacSha256(base, encodeUtf8(hash));
}

export function entityChunkKey(
  privateKey: number[],
  kind: string,
  hash: string,
  index: number
): number[] | undefined {
  if (!indexValid(index)) {
    return undefined;
  }
  const base = entityBlobKey(privateKey, kind, hash);
  return base === undefined
    ? undefined
    : hmacSha256(base, encodeUtf8("chunk/" + index));
}

function zeroNonce(): number[] {
  return [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
}

export function sealEntityChunk(
  privateKey: number[],
  kind: string,
  hash: string,
  index: number,
  plaintext: number[]
): number[] | undefined {
  if (
    !plaintext.length ||
    plaintext.length > entityChunkBytes ||
    !validBytes(plaintext)
  ) {
    return undefined;
  }
  // The released deterministic format requires the whole-content hash. Check it
  // for a short first chunk to prevent accidental key/nonce reuse for that case.
  if (index === 0 && plaintext.length < entityChunkBytes) {
    const actual = digestSha256(plaintext);
    if (actual === undefined || encodeHex(actual) !== hash) {
      return undefined;
    }
  }
  const key = entityChunkKey(privateKey, kind, hash, index);
  return key === undefined
    ? undefined
    : sealChunk(
        key,
        zeroNonce(),
        plaintext,
        encodeUtf8("daochi-entity-v1/blob/" + kind + "/" + index)
      );
}

export function openEntityChunk(
  privateKey: number[],
  kind: string,
  hash: string,
  index: number,
  sealed: number[]
): number[] | undefined {
  if (sealed.length <= 16 || sealed.length > entityChunkBytes + 16) {
    return undefined;
  }
  const key = entityChunkKey(privateKey, kind, hash, index);
  return key === undefined
    ? undefined
    : openChunk(
        key,
        zeroNonce(),
        sealed,
        encodeUtf8("daochi-entity-v1/blob/" + kind + "/" + index)
      );
}

export function entityRecordMetadataValid(metadata: EntityRecordMetadata): boolean {
  return (
    hashValid(metadata.account_id) &&
    entityKindValid(metadata.kind) &&
    plain(metadata.id, entityRecordIdMaximum) &&
    plain(metadata.schema, entityRecordSchemaMaximum)
  );
}

export function entityRecordCollection(kind: string): string | undefined {
  return entityKindValid(kind) ? "private.entity.v1." + kind : undefined;
}

export function entityRecordKind(collection: string): string | undefined {
  const prefix = "private.entity.v1.";
  if (collection.slice(0, prefix.length) !== prefix) {
    return undefined;
  }
  const kind = collection.slice(prefix.length);
  return entityKindValid(kind) ? kind : undefined;
}

export function entityRecordNonceText(nonce: number[]): string | undefined {
  return nonce.length === entityRecordNonceBytes ? encodeBase64Url(nonce) : undefined;
}

export function sealEntityRecord(
  privateKey: number[],
  metadata: EntityRecordMetadata,
  plaintext: number[],
  nonce: number[]
): string | undefined {
  if (
    !entityRecordMetadataValid(metadata) ||
    !plaintext.length ||
    plaintext.length > entityRecordPlainMaximum
  ) {
    return undefined;
  }
  const key = entityRecordKey(privateKey, metadata.kind);
  if (key === undefined) {
    return undefined;
  }
  const envelope = sealRecordV1(
    {
      account_id: metadata.account_id,
      app_id: "entity",
      collection: "private.entity.v1." + metadata.kind,
      id: metadata.id,
      schema: metadata.schema,
      key_id: entityRecordKeyId
    },
    key,
    nonce,
    plaintext
  );
  if (envelope === undefined) {
    return undefined;
  }
  const text = encodeBase64Url(encodeUtf8(envelope));
  return text !== undefined && text.length <= entityRecordTextMaximum
    ? text
    : undefined;
}

export function entityRecordEnvelope(text: string): number[] | undefined {
  return text.length > 0 && text.length <= entityRecordTextMaximum
    ? decodeBase64Url(text, Math.floor((entityRecordTextMaximum * 3) / 4))
    : undefined;
}

function field(members: JsonMember[], name: string): string | undefined {
  const raw = memberText(members, name);
  if (raw === undefined) {
    return undefined;
  }
  const value = parseJson(raw).value;
  return typeof value === "string" ? value : undefined;
}

function encodedField(members: JsonMember[], name: string): string | undefined {
  const raw = memberText(members, name);
  // The original decodes the literal quoted span, so escaped Base64 is invalid.
  return raw !== undefined &&
    raw.charAt(0) === '"' &&
    raw.charAt(raw.length - 1) === '"'
    ? raw.slice(1, raw.length - 1)
    : undefined;
}

export function openEntityRecord(
  privateKey: number[],
  metadata: EntityRecordMetadata,
  envelope: string,
  maximumPlaintext: number
): OpenedEntityRecord | undefined {
  // On open, the authoritative schema is read from the authenticated envelope.
  if (
    !entityRecordMetadataValid({
      account_id: metadata.account_id,
      kind: metadata.kind,
      id: metadata.id,
      schema: "x"
    }) ||
    envelope.length < 2 ||
    envelope.length >= 2147483647 ||
    envelope.charAt(0) !== "{" ||
    Math.floor(maximumPlaintext) !== maximumPlaintext ||
    maximumPlaintext < 0 ||
    maximumPlaintext > 9007199254740975
  ) {
    return undefined;
  }
  const members = objectMembers(envelope);
  if (members === undefined) {
    return undefined;
  }
  if (
    field(members, "profile") !== "daochi-record-v1" ||
    field(members, "alg") !== "xchacha20poly1305" ||
    field(members, "key_id") !== entityRecordKeyId
  ) {
    return undefined;
  }
  const rawAAD = memberText(members, "aad");
  if (rawAAD === undefined) {
    return undefined;
  }
  const named = objectMembers(rawAAD);
  if (named === undefined) {
    return undefined;
  }
  const schema = field(named, "schema");
  if (
    schema === undefined ||
    !plain(schema, 128) ||
    field(named, "account_id") !== metadata.account_id ||
    field(named, "app_id") !== "entity" ||
    field(named, "collection") !== "private.entity.v1." + metadata.kind ||
    field(named, "id") !== metadata.id
  ) {
    return undefined;
  }
  const aad = recordAAD({
    account_id: metadata.account_id,
    app_id: "entity",
    collection: "private.entity.v1." + metadata.kind,
    id: metadata.id,
    schema
  });
  const iv = encodedField(members, "nonce"),
    body = encodedField(members, "ciphertext");
  if (aad === undefined || iv === undefined || body === undefined) {
    return undefined;
  }
  const nonce = decodeBase64Url(iv, 24),
    sealed = decodeBase64Url(body, maximumPlaintext + 16);
  if (
    nonce === undefined ||
    nonce.length !== 24 ||
    sealed === undefined ||
    sealed.length <= 16
  ) {
    return undefined;
  }
  const key = entityRecordKey(privateKey, metadata.kind);
  if (key === undefined) {
    return undefined;
  }
  const plaintext = openRecord(key, nonce, sealed, encodeUtf8(aad));
  return plaintext === undefined ? undefined : { schema, plaintext };
}
