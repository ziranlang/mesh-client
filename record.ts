// Released encrypted record formats; callers explicitly choose a version and
// supply the content key and a fresh nonce. Importing this module binds no host.
import { parseJson } from "ziran";
import { validBytes } from "../bytes/array";
import { encodeBase64Url, decodeBase64Url } from "../bytes/base64url";
import { encodeUtf8 } from "../text/utf8";
import { objectMembers, memberText } from "../json/members";
import { seal, open } from "../crypto/xchacha20-poly1305";

export interface RecordMetadata {
  account_id: string;
  app_id: string;
  collection: string;
  id: string;
  schema: string;
}

export interface RecordHeader extends RecordMetadata {
  key_id: string;
}

export interface RecordIdentity {
  account_id: string;
  app_id: string;
  collection: string;
  id: string;
}

export interface OpenedRecord {
  key_id: string;
  schema: string;
  nonce: number[];
  plaintext: number[];
}

export const recordPlainMaximum = 8388608;

function plain(text: string, maximum: number): boolean {
  if (!text.length || text.length > maximum) {
    return false;
  }
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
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

function identity(value: RecordIdentity): boolean {
  if (
    value.account_id.length !== 64 ||
    !plain(value.app_id, 64) ||
    !plain(value.collection, 128) ||
    !plain(value.id, 256)
  ) {
    return false;
  }
  for (let i = 0; i < 64; i++) {
    const c = value.account_id.charCodeAt(i);
    if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102))) {
      return false;
    }
  }
  return true;
}

export function recordAAD(value: RecordMetadata): string | undefined {
  if (!identity(value) || !plain(value.schema, 128)) {
    return undefined;
  }
  return JSON.stringify({
    account_id: value.account_id,
    app_id: value.app_id,
    collection: value.collection,
    id: value.id,
    schema: value.schema
  });
}

function aadV2(value: RecordHeader): string | undefined {
  if (!identity(value) || !plain(value.key_id, 128) || !plain(value.schema, 128)) {
    return undefined;
  }
  const text =
    "mesh-record-v2\n" +
    value.account_id +
    "\n" +
    value.app_id +
    "\n" +
    value.collection +
    "\n" +
    value.id +
    "\n" +
    value.key_id +
    "\n" +
    value.schema;
  return text.length <= 768 ? text : undefined;
}

function input(key: number[], nonce: number[], plaintext: number[]): boolean {
  return (
    key.length === 32 &&
    nonce.length === 24 &&
    validBytes(key) &&
    validBytes(nonce) &&
    validBytes(plaintext)
  );
}

export function sealRecordV1(
  header: RecordHeader,
  key: number[],
  nonce: number[],
  plaintext: number[]
): string | undefined {
  const aad = recordAAD(header);
  if (
    aad === undefined ||
    !plain(header.key_id, 128) ||
    plaintext.length > recordPlainMaximum ||
    !input(key, nonce, plaintext)
  ) {
    return undefined;
  }
  const ciphertext = seal(key, nonce, plaintext, encodeUtf8(aad));
  if (ciphertext === undefined) {
    return undefined;
  }
  const encoded = encodeBase64Url(ciphertext),
    iv = encodeBase64Url(nonce);
  if (encoded === undefined || iv === undefined) {
    return undefined;
  }
  return (
    '{"aad":' +
    aad +
    ',"alg":"xchacha20poly1305","ciphertext":"' +
    encoded +
    '","key_id":"' +
    header.key_id +
    '","nonce":"' +
    iv +
    '","profile":"daochi-record-v1"}'
  );
}

export function openRecordV1(
  metadata: RecordMetadata,
  key: number[],
  encoded: string
): OpenedRecord | undefined {
  const aad = recordAAD(metadata);
  if (
    aad === undefined ||
    key.length !== 32 ||
    !validBytes(key) ||
    encoded.length > 11186200
  ) {
    return undefined;
  }
  const members = objectMembers(encoded);
  if (members === undefined || members.length !== 6) {
    return undefined;
  }
  const fields = members;
  const names = ["aad", "alg", "ciphertext", "key_id", "nonce", "profile"];
  for (let i = 0; i < names.length; i++) {
    let count = 0;
    for (let j = 0; j < members.length; j++) {
      if (members[j].name === names[i]) {
        count++;
      }
    }
    if (count !== 1) {
      return undefined;
    }
  }
  if (memberText(members, "aad") !== aad) {
    return undefined;
  }
  function field(name: string): unknown {
    const raw = memberText(fields, name);
    return raw === undefined ? undefined : parseJson(raw).value;
  }
  const alg = field("alg"),
    profile = field("profile"),
    keyId = field("key_id"),
    iv = field("nonce"),
    body = field("ciphertext");
  if (
    alg !== "xchacha20poly1305" ||
    profile !== "daochi-record-v1" ||
    typeof keyId !== "string" ||
    !plain(keyId, 128) ||
    typeof iv !== "string" ||
    typeof body !== "string"
  ) {
    return undefined;
  }
  const nonce = decodeBase64Url(iv, 24),
    sealed = decodeBase64Url(body, recordPlainMaximum + 16);
  if (nonce === undefined || nonce.length !== 24 || sealed === undefined) {
    return undefined;
  }
  const plaintext = open(key, nonce, sealed, encodeUtf8(aad));
  return plaintext === undefined
    ? undefined
    : { key_id: keyId, schema: metadata.schema, nonce, plaintext };
}

export function sealRecordV2(
  header: RecordHeader,
  key: number[],
  nonce: number[],
  plaintext: number[]
): string | undefined {
  const aad = aadV2(header);
  if (aad === undefined || !input(key, nonce, plaintext)) {
    return undefined;
  }
  const ciphertext = seal(key, nonce, plaintext, encodeUtf8(aad));
  if (ciphertext === undefined) {
    return undefined;
  }
  const raw = [77, 82, 86, 50];
  for (let i = 0; i < 24; i++) {
    raw.push(nonce[i]);
  }
  raw.push(header.key_id.length);
  for (let i = 0; i < header.key_id.length; i++) {
    raw.push(header.key_id.charCodeAt(i));
  }
  raw.push(header.schema.length);
  for (let i = 0; i < header.schema.length; i++) {
    raw.push(header.schema.charCodeAt(i));
  }
  for (let i = 0; i < ciphertext.length; i++) {
    raw.push(ciphertext[i]);
  }
  return encodeBase64Url(raw);
}

export function openRecordV2(
  owner: RecordIdentity,
  key: number[],
  encoded: string,
  maximumPlaintext: number
): OpenedRecord | undefined {
  if (
    !identity(owner) ||
    key.length !== 32 ||
    !validBytes(key) ||
    Math.floor(maximumPlaintext) !== maximumPlaintext ||
    maximumPlaintext < 0 ||
    maximumPlaintext > 9007199254740689
  ) {
    return undefined;
  }
  const raw = decodeBase64Url(encoded, maximumPlaintext + 302);
  if (
    raw === undefined ||
    raw.length < 48 ||
    raw[0] !== 77 ||
    raw[1] !== 82 ||
    raw[2] !== 86 ||
    raw[3] !== 50
  ) {
    return undefined;
  }
  const nonce: number[] = [],
    sealed: number[] = [];
  for (let i = 4; i < 28; i++) {
    nonce.push(raw[i]);
  }
  let at = 29,
    keyId = "",
    schema = "";
  const klen = raw[28];
  if (klen < 1 || klen > 128 || at + klen + 1 > raw.length) {
    return undefined;
  }
  for (let i = 0; i < klen; i++) {
    keyId += String.fromCharCode(raw[at++]);
  }
  const slen = raw[at++];
  if (slen < 1 || slen > 128 || at + slen + 16 > raw.length) {
    return undefined;
  }
  for (let i = 0; i < slen; i++) {
    schema += String.fromCharCode(raw[at++]);
  }
  if (raw.length - at > maximumPlaintext + 16) {
    return undefined;
  }
  const aad = aadV2({
    account_id: owner.account_id,
    app_id: owner.app_id,
    collection: owner.collection,
    id: owner.id,
    key_id: keyId,
    schema
  });
  if (aad === undefined) {
    return undefined;
  }
  for (let i = at; i < raw.length; i++) {
    sealed.push(raw[i]);
  }
  const plaintext = open(key, nonce, sealed, encodeUtf8(aad));
  return plaintext === undefined
    ? undefined
    : { key_id: keyId, schema, nonce, plaintext };
}
