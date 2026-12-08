// Owner-signed authorization grants, rendezvous claiming and owner-authorized
// request headers, ported from the released Mesh client
// (git.waozi.xyz/ziranlang/mesh-client 490dd30: authorization.zi,
// authorization_owner.zi). Legacy daochi-* protocol constants below are
// released bytes; keep them unchanged. Importing this module binds no host:
// the account signer, device signer, random source and ML-DSA-44 verifier are
// injected. The original GrantStorage/ViewGrant pair collapses into one
// parser that keeps the original per-field limits.
import { parseJson } from "ziran";
import { decodeHex, encodeHex, isHex } from "../bytes/hex";
import { digestSha256, sha256 } from "../crypto/sha256";
import { objectMembers } from "../json/members";
import { byteLength } from "../text/utf8";
import type { Verified } from "../mldsa44/keys";
import type { Header, Request } from "../http/text";
import type { AuthCode, Signer } from "./auth";
import type { BoundSession, Transport } from "./login";
import { nodeOrigin } from "./origin";
import type { Device, DeviceSigner } from "./records";
import { sessionValid } from "./session";
import type { Session } from "./session";

export interface GrantScope {
  collection: string;
  visibility: string;
  read: boolean;
  write: boolean;
  key_id: string;
  key_envelope: string;
}

export interface Grant {
  version: number;
  account_id: string;
  grant_id: string;
  request_id: string;
  app_id: string;
  client_id: string;
  node_id: string;
  audience: string;
  signing_key: string;
  encryption_key: string;
  issued_at: number;
  not_before: number;
  expires_at: number;
  nonce: string;
  bot_id: number;
  telegram_id: number;
  telegram_stars: boolean;
  scopes: GrantScope[];
  signature: string;
}

export interface RequestedScope {
  collection: string;
  read: boolean;
  write: boolean;
}

export interface SessionChallenge {
  grant_id: string;
  challenge: string;
  node_id: string;
  audience: string;
  expires_at: number;
}

export interface DelegateSession {
  session_id: string;
  grant_id: string;
  challenge: string;
  expires_at: number;
}

export interface OwnerRendezvous {
  request_id: string;
  grant_id: string;
  account_id: string;
  app_id: string;
  node_id: string;
  audience: string;
  expires_at: number;
  bot_id: number;
  telegram_id: number;
  client_id: string;
  signing_key: string;
  encryption_key: string;
  challenge: string;
  status: string;
  scopes: RequestedScope[];
}

export interface PublicRendezvous {
  request_id: string;
  grant_id: string;
  app_id: string;
  node_id: string;
  audience: string;
  expires_at: number;
  challenge: string;
  status: string;
}
// transaction.zi SyncTransaction; records.ts shares its wire format and the
// validity check lives here for the owner header.
export interface SyncTransaction {
  account_id: string;
  app_id: string;
  device_key_id: string;
  tx_id: string;
  nonce: string;
  body_sha256_hex: string;
  expires_at: number;
}
// The original ML-DSA-44 provider contract (modules/mldsa44/keys.ts verify).
export type GrantVerifier = (
  publicKey: string,
  message: string,
  signature: string
) => Verified;

const integerLimit = 9007199254740991,
  serverClockLimit = 9007199254740691,
  grantLifetime = 2592000,
  telegramIdLimit = 4503599627370495,
  scopeLimit = 16,
  keyEnvelopeLimit = 16384,
  audienceLimit = 512,
  initDataLimit = 16384,
  transactionExpiry = 300,
  serverClockWindow = 86400,
  ownerMessageMax = 2048,
  ownerHeaderMax = 8192,
  registrationMessageMax = 1024,
  registrationBodyMax = 6144,
  registrationReplyMax = 2047,
  requestTimeout = 30000,
  ownerReplyMax = 5242880,
  urlMax = 2047;
const registrationPath = "/api/v1/account/devices";

// Lowercase hex only, exactly like the original LowerHex.
export function lowerHex(value: string, size: number): boolean {
  if (value.length !== size) {
    return false;
  }
  for (let i = 0; i < size; i++) {
    const c = value.charCodeAt(i);
    if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102))) {
      return false;
    }
  }
  return true;
}

function lineText(value: string, limit: number): boolean {
  if (!value.length || value.length > limit) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c < 33 || c >= 127) {
      return false;
    }
  }
  return true;
}

export function identifier(value: string, minimum: number, maximum: number): boolean {
  if (value.length < minimum || value.length > maximum) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (!(
      (c >= 97 && c <= 122) ||
      (c >= 65 && c <= 90) ||
      (c >= 48 && c <= 57) ||
      c === 46 ||
      c === 58 ||
      c === 45 ||
      c === 95
    )) {
      return false;
    }
  }
  return true;
}

export function namespace(value: string): boolean {
  return identifier(value, 1, 64);
}
// Approved collection keys only; account.* and private.inbe.v1.* stay
// reserved exactly like the released checker.
export function collection(value: string): boolean {
  if (
    value.length < 9 ||
    value.length > 64 ||
    value.slice(0, 8) === "account." ||
    (value.length >= 16 && value.slice(0, 16) === "private.inbe.v1.")
  ) {
    return false;
  }
  let component = 0,
    start = 0,
    cursor = 0;
  while (cursor <= value.length) {
    if (cursor === value.length || value.charCodeAt(cursor) === 46) {
      const segment = value.slice(start, cursor);
      if (!identifier(segment, 1, 64)) {
        return false;
      }
      if (
        component === 0 &&
        segment !== "private" &&
        segment !== "shared" &&
        segment !== "friends" &&
        segment !== "public"
      ) {
        return false;
      }
      if (component === 2) {
        if (
          segment.length < 2 ||
          segment.length > 5 ||
          segment.charCodeAt(0) !== 118 ||
          segment.charCodeAt(1) < 49 ||
          segment.charCodeAt(1) > 57
        ) {
          return false;
        }
        for (let index = 2; index <= segment.length - 1; index++) {
          const c = segment.charCodeAt(index);
          if (c < 48 || c > 57) {
            return false;
          }
        }
      }
      component++;
      start = cursor + 1;
    }
    cursor++;
  }
  return component >= 4;
}

function compareText(left: string, right: string): number {
  let index = 0;
  while (index < left.length && index < right.length) {
    const a = left.charCodeAt(index),
      b = right.charCodeAt(index);
    if (a < b) {
      return -1;
    }
    if (a > b) {
      return 1;
    }
    index++;
  }
  if (left.length === right.length) {
    return 0;
  }
  return left.length < right.length ? -1 : 1;
}
// wire.zi Hex64: upper or lower case digits, exactly 64.
function hex64(value: string): boolean {
  return isHex(value, 64);
}
// transaction.zi PlainText.
function plainText(value: string): boolean {
  if (!value.length) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c < 33 || c >= 127 || c === 34 || c === 92) {
      return false;
    }
  }
  return true;
}

// The original JSON scanner: positions become raw value spans. Unknown
// members and duplicates fail; escaped aliases decode before matching, so
// "\u006bey" collides with "key" and cannot bypass duplicate detection.
function spaceAt(text: string, at: number): number {
  while (
    at >= 0 &&
    at < text.length &&
    (text.charAt(at) === " " ||
      text.charAt(at) === "\n" ||
      text.charAt(at) === "\r" ||
      text.charAt(at) === "\t")
  ) {
    at++;
  }
  return at;
}

function stringEndAt(text: string, at: number): number {
  for (let i = at + 1; i < text.length; i++) {
    if (text.charAt(i) === "\\") {
      i++;
    } else if (text.charAt(i) === '"') {
      return i + 1;
    }
  }
  return text.length;
}

function valueEndAt(text: string, at: number): number {
  let depth = 0;
  for (let i = at; i < text.length; i++) {
    const c = text.charAt(i);
    if (c === '"') {
      const end = stringEndAt(text, i);
      if (!depth) {
        return end;
      }
      i = end - 1;
    } else if (c === "{" || c === "[") {
      depth++;
    } else if (c === "}" || c === "]") {
      if (!depth) {
        return i;
      }
      depth--;
      if (!depth) {
        return i + 1;
      }
    } else if (
      !depth &&
      (c === "," || c === " " || c === "\n" || c === "\r" || c === "\t")
    ) {
      return i;
    }
  }
  return text.length;
}

type Fields = (string | undefined)[];

function objectFields(json: string, at: number, names: string[]): Fields | undefined {
  const values: Fields = [];
  for (let i = 0; i < names.length; i++) {
    values.push(undefined);
  }
  if (at < 0 || at >= json.length || json.charAt(at) !== "{") {
    return undefined;
  }
  const members = objectMembers(json.slice(at, valueEndAt(json, at)));
  if (members === undefined) {
    return undefined;
  }
  for (let i = 0; i < members.length; i++) {
    let selected = -1;
    for (let j = 0; j < names.length; j++) {
      if (members[i].name === names[j]) {
        selected = j;
      }
    }
    if (selected < 0 || values[selected] !== undefined) {
      return undefined;
    }
    values[selected] = members[i].text;
  }
  return values;
}

function arraySpans(text: string): string[] | undefined {
  if (text.length < 2 || text.charAt(0) !== "[") {
    return undefined;
  }
  const items: string[] = [];
  let cursor = spaceAt(text, 1);
  if (cursor < text.length && text.charAt(cursor) === "]") {
    return items;
  }
  while (cursor < text.length) {
    const end = valueEndAt(text, cursor);
    if (end <= cursor) {
      return undefined;
    }
    items.push(text.slice(cursor, end));
    cursor = spaceAt(text, end);
    if (cursor >= text.length) {
      return undefined;
    }
    if (text.charAt(cursor) === "]") {
      return items;
    }
    if (text.charAt(cursor) !== ",") {
      return undefined;
    }
    cursor = spaceAt(text, cursor + 1);
    if (
      cursor >= text.length ||
      text.charAt(cursor) === "]" ||
      text.charAt(cursor) === "}"
    ) {
      return undefined;
    }
  }
  return undefined;
}
// The original ReadStringText: decoded UTF-8 capped to the storage field,
// then truncated at the first NUL like every TextUntilNul read.
function memberString(value: string | undefined, maximum: number): string | undefined {
  if (value === undefined || value.charAt(0) !== '"' || value.length < 2) {
    return undefined;
  }
  const decoded = parseJson(value);
  if (!decoded.ok || typeof decoded.value !== "string") {
    return undefined;
  }
  if (byteLength(decoded.value) > maximum) {
    return undefined;
  }
  const nul = decoded.value.indexOf("\u0000");
  return nul >= 0 ? decoded.value.slice(0, nul) : decoded.value;
}
// The original ReadInteger: digits only, capped at 2^53-1.
function memberInteger(value: string | undefined): number | undefined {
  if (value === undefined || !value.length) {
    return undefined;
  }
  let result = 0;
  for (let i = 0; i < value.length; i++) {
    const digit = value.charCodeAt(i) - 48;
    if (digit < 0 || digit > 9 || result > (integerLimit - digit) / 10) {
      return undefined;
    }
    result = result * 10 + digit;
  }
  return result;
}

function memberBoolean(value: string | undefined): boolean | undefined {
  return value === "true" ? true : value === "false" ? false : undefined;
}
// The original WholeJson: one complete value with optional trailing space.
export function wholeJson(json: string): boolean {
  if (!json.length || json.length > 1048576) {
    return false;
  }
  const end = valueEndAt(json, 0);
  return end > 0 && spaceAt(json, end) === json.length;
}

function untilNul(text: string): string {
  const at = text.indexOf("\u0000");
  return at >= 0 ? text.slice(0, at) : text;
}

// The original wire writer: control bytes escape with upper-case hex digits.
function quote(text: string): string {
  const quoted = JSON.stringify(text);
  let result = "",
    start = 0;
  for (let i = 0; i < quoted.length; i++) {
    if (quoted.charAt(i) !== "\\") {
      continue;
    }
    i++;
    if (quoted.slice(i, i + 3) === "u00") {
      result += quoted.slice(start, i + 3);
      for (let digit = i + 3; digit < i + 5; digit++) {
        const code = quoted.charCodeAt(digit);
        result += String.fromCharCode(code >= 97 && code <= 102 ? code - 32 : code);
      }
      i += 4;
      start = i + 1;
    }
  }
  return result + quoted.slice(start);
}

function textField(name: string, value: string): string {
  return '"' + name + '":' + quote(value);
}

function numberField(name: string, value: number): string {
  return '"' + name + '":' + String(value);
}

// The original GrantValid: one invalid field rejects the whole grant, scopes
// stay strictly ordered and every limit matches the released checker.
export function grantValid(grant: Grant, now: number): boolean {
  if (
    grant.version !== 1 ||
    !lowerHex(grant.account_id, 64) ||
    !lowerHex(grant.grant_id, 32) ||
    !lowerHex(grant.request_id, 32) ||
    !namespace(grant.app_id) ||
    !lowerHex(grant.client_id, 64) ||
    !lowerHex(grant.node_id, 64) ||
    !lineText(grant.audience, audienceLimit) ||
    !lowerHex(grant.signing_key, 64) ||
    !lowerHex(grant.encryption_key, 2368) ||
    !lowerHex(grant.nonce, 32) ||
    grant.issued_at <= 0 ||
    grant.issued_at > now ||
    grant.not_before < grant.issued_at ||
    grant.not_before > now ||
    grant.expires_at <= now ||
    grant.expires_at - grant.issued_at > grantLifetime ||
    grant.scopes.length < 1 ||
    grant.scopes.length > scopeLimit ||
    grant.bot_id < 0 ||
    grant.telegram_id < 0 ||
    grant.bot_id > integerLimit ||
    grant.telegram_id > telegramIdLimit ||
    (grant.bot_id === 0) !== (grant.telegram_id === 0) ||
    (grant.telegram_stars && grant.bot_id === 0)
  ) {
    return false;
  }
  let previous = "";
  for (let i = 0; i < grant.scopes.length; i++) {
    const scope = grant.scopes[i];
    if (
      !collection(scope.collection) ||
      compareText(scope.collection, previous) <= 0 ||
      (!scope.read && !scope.write) ||
      (scope.visibility !== "private" &&
        scope.visibility !== "shared" &&
        scope.visibility !== "friends" &&
        scope.visibility !== "public") ||
      !identifier(scope.key_id, 8, 128) ||
      scope.key_envelope.length < 1 ||
      scope.key_envelope.length > keyEnvelopeLimit
    ) {
      return false;
    }
    previous = scope.collection;
  }
  return true;
}
// The original BuildGrantMessage: the exact bytes the owner ML-DSA-44 key
// signs. Every scope carries the sha256 of its key envelope; telegram stars
// purchases append one final line.
export function buildGrantMessage(grant: Grant): string | undefined {
  if (!grantValid(grant, grant.not_before)) {
    return undefined;
  }
  let message =
    "mesh-authorization-v1\n1\n" +
    grant.account_id +
    "\n" +
    grant.grant_id +
    "\n" +
    grant.request_id +
    "\n" +
    grant.app_id +
    "\n" +
    grant.client_id +
    "\n" +
    grant.node_id +
    "\n" +
    grant.audience +
    "\n" +
    grant.signing_key +
    "\n" +
    grant.encryption_key +
    "\n" +
    grant.issued_at +
    "\n" +
    grant.not_before +
    "\n" +
    grant.expires_at +
    "\n" +
    grant.nonce +
    "\n" +
    grant.bot_id +
    "\n" +
    grant.telegram_id +
    "\n" +
    grant.scopes.length +
    "\n";
  for (let i = 0; i < grant.scopes.length; i++) {
    const scope = grant.scopes[i];
    message +=
      scope.collection +
      "\n" +
      scope.visibility +
      "\n" +
      (scope.read ? "read" : "") +
      "\n" +
      (scope.write ? "write" : "") +
      "\n" +
      scope.key_id +
      "\n" +
      sha256(scope.key_envelope) +
      "\n";
  }
  if (grant.telegram_stars) {
    message += "telegram-stars-purchases\n";
  }
  return message;
}
// The original BuildGrantBody: the approved grant JSON exactly as released,
// field order and comma placement included.
export function buildGrantBody(grant: Grant): string | undefined {
  if (!grantValid(grant, grant.not_before) || !lowerHex(grant.signature, 4840)) {
    return undefined;
  }
  let body =
    '{"version":1,' +
    textField("account_id", grant.account_id) +
    "," +
    textField("grant_id", grant.grant_id) +
    "," +
    textField("request_id", grant.request_id) +
    "," +
    textField("app_id", grant.app_id) +
    "," +
    textField("client_id", grant.client_id) +
    "," +
    textField("node_id", grant.node_id) +
    "," +
    textField("audience", grant.audience) +
    "," +
    textField("signing_key", grant.signing_key) +
    "," +
    textField("encryption_key", grant.encryption_key) +
    "," +
    numberField("issued_at", grant.issued_at) +
    "," +
    numberField("not_before", grant.not_before) +
    "," +
    numberField("expires_at", grant.expires_at) +
    "," +
    textField("nonce", grant.nonce) +
    "," +
    numberField("bot_id", grant.bot_id) +
    "," +
    numberField("telegram_id", grant.telegram_id) +
    ',"scopes":[';
  for (let i = 0; i < grant.scopes.length; i++) {
    const scope = grant.scopes[i];
    if (i > 0) {
      body += ",";
    }
    body +=
      "{" +
      textField("collection", scope.collection) +
      "," +
      textField("visibility", scope.visibility) +
      ',"read":' +
      (scope.read ? "true" : "false") +
      ',"write":' +
      (scope.write ? "true" : "false") +
      "," +
      textField("key_id", scope.key_id) +
      "," +
      textField("key_envelope", scope.key_envelope) +
      "}";
  }
  body += "]";
  if (grant.telegram_stars) {
    body += ',"telegram_stars":true';
  }
  body += "," + textField("signature", grant.signature) + "}";
  return body;
}
// The original ReadGrantAt with the storage limits of GrantStorage; the
// separate GrantStorage/ViewGrant pair collapses into one parser. The first
// eighteen members are required, telegram_stars is optional and defaults off.
export function readGrantAt(json: string, at: number): Grant | undefined {
  at = spaceAt(json, at);
  const names = [
    "version",
    "account_id",
    "grant_id",
    "request_id",
    "app_id",
    "client_id",
    "node_id",
    "audience",
    "signing_key",
    "encryption_key",
    "issued_at",
    "not_before",
    "expires_at",
    "nonce",
    "bot_id",
    "telegram_id",
    "scopes",
    "signature",
    "telegram_stars"
  ];
  const fields = objectFields(json, at, names);
  if (fields === undefined) {
    return undefined;
  }
  const version = memberInteger(fields[0]);
  const account_id = memberString(fields[1], 64),
    grant_id = memberString(fields[2], 32),
    request_id = memberString(fields[3], 32),
    app_id = memberString(fields[4], 64),
    client_id = memberString(fields[5], 64),
    node_id = memberString(fields[6], 64),
    audience = memberString(fields[7], audienceLimit),
    signing_key = memberString(fields[8], 64),
    encryption_key = memberString(fields[9], 2368),
    nonce = memberString(fields[13], 32),
    signature = memberString(fields[17], 4840);
  const issued_at = memberInteger(fields[10]),
    not_before = memberInteger(fields[11]),
    expires_at = memberInteger(fields[12]),
    bot_id = memberInteger(fields[14]),
    telegram_id = memberInteger(fields[15]);
  const stars = memberBoolean(fields[18]);
  if (fields[18] !== undefined && stars === undefined) {
    return undefined;
  }
  const telegram_stars = stars === true;
  if (
    version === undefined ||
    version !== 1 ||
    account_id === undefined ||
    grant_id === undefined ||
    request_id === undefined ||
    app_id === undefined ||
    client_id === undefined ||
    node_id === undefined ||
    audience === undefined ||
    signing_key === undefined ||
    encryption_key === undefined ||
    issued_at === undefined ||
    not_before === undefined ||
    expires_at === undefined ||
    nonce === undefined ||
    bot_id === undefined ||
    telegram_id === undefined ||
    signature === undefined
  ) {
    return undefined;
  }
  const spans = arraySpans(fields[16] ?? "");
  if (spans === undefined || spans.length < 1 || spans.length > scopeLimit) {
    return undefined;
  }
  const scopeNames = [
    "collection",
    "visibility",
    "read",
    "write",
    "key_id",
    "key_envelope"
  ];
  const scopes: GrantScope[] = [];
  for (let i = 0; i < spans.length; i++) {
    const values = objectFields(spans[i], 0, scopeNames);
    if (values === undefined) {
      return undefined;
    }
    const item_collection = memberString(values[0], 64),
      visibility = memberString(values[1], 7),
      read = memberBoolean(values[2]),
      write = memberBoolean(values[3]),
      key_id = memberString(values[4], 128),
      key_envelope = memberString(values[5], keyEnvelopeLimit);
    if (
      item_collection === undefined ||
      visibility === undefined ||
      read === undefined ||
      write === undefined ||
      key_id === undefined ||
      key_envelope === undefined
    ) {
      return undefined;
    }
    scopes.push({
      collection: item_collection,
      visibility,
      read,
      write,
      key_id,
      key_envelope
    });
  }
  return {
    version: 1,
    account_id,
    grant_id,
    request_id,
    app_id,
    client_id,
    node_id,
    audience,
    signing_key,
    encryption_key,
    issued_at,
    not_before,
    expires_at,
    nonce,
    bot_id,
    telegram_id,
    telegram_stars,
    scopes,
    signature
  };
}
// The original VerifyGrantSignature: the account_id must be the sha256 of the
// decoded owner key and the injected ML-DSA-44 verifier decides the rest.
export function verifyGrantSignature(
  grant: Grant,
  owner_public_key: string,
  now: number,
  verify: GrantVerifier
): boolean {
  if (
    !grantValid(grant, now) ||
    !lowerHex(owner_public_key, 2624) ||
    !lowerHex(grant.signature, 4840)
  ) {
    return false;
  }
  const message = buildGrantMessage(grant);
  if (message === undefined) {
    return false;
  }
  const keyBytes = decodeHex(owner_public_key);
  if (keyBytes === undefined) {
    return false;
  }
  const identity = digestSha256(keyBytes);
  if (identity === undefined || encodeHex(identity) !== grant.account_id) {
    return false;
  }
  const checked = verify(owner_public_key, message, grant.signature);
  return checked.ok && checked.valid;
}
// The original BuildAuthorizationRequest: sorted scopes, at least one.
export function buildAuthorizationRequest(
  app_id: string,
  telegram: boolean,
  scopes: RequestedScope[]
): string | undefined {
  if (!namespace(app_id) || scopes.length < 1 || scopes.length > scopeLimit) {
    return undefined;
  }
  let body =
    "{" +
    textField("app_id", app_id) +
    ',"telegram":' +
    (telegram ? "true" : "false") +
    ',"scopes":[';
  let index = 0,
    previous = "";
  for (let i = 0; i < scopes.length; i++) {
    const scope = scopes[i];
    if (
      !collection(scope.collection) ||
      compareText(scope.collection, previous) <= 0 ||
      (!scope.read && !scope.write)
    ) {
      return undefined;
    }
    if (index > 0) {
      body += ",";
    }
    body +=
      "{" +
      textField("collection", scope.collection) +
      ',"read":' +
      (scope.read ? "true" : "false") +
      ',"write":' +
      (scope.write ? "true" : "false") +
      "}";
    previous = scope.collection;
    index++;
  }
  body += "]}";
  return body;
}
// The original BuildIDBody.
export function buildIdBody(
  name: string,
  id: string,
  app_id: string
): string | undefined {
  if (
    (name !== "request_id" && name !== "grant_id") ||
    !lowerHex(id, 32) ||
    (app_id !== "" && !namespace(app_id))
  ) {
    return undefined;
  }
  let body = "{" + textField(name, id);
  if (app_id !== "") {
    body += "," + textField("app_id", app_id);
  }
  return body + "}";
}
// The original HashText: sha256 over the exact bytes of the value.
export function hashText(value: string): string {
  return sha256(value);
}
// The original ReadChallenge.
export function readChallenge(json: string): SessionChallenge | undefined {
  if (!wholeJson(json)) {
    return undefined;
  }
  const names = ["grant_id", "challenge", "node_id", "audience", "expires_at"];
  const fields = objectFields(json, 0, names);
  if (fields === undefined) {
    return undefined;
  }
  const grant_id = memberString(fields[0], 32),
    challenge = memberString(fields[1], 32),
    node_id = memberString(fields[2], 64),
    audience = memberString(fields[3], audienceLimit),
    expires_at = memberInteger(fields[4]);
  if (
    grant_id === undefined ||
    challenge === undefined ||
    node_id === undefined ||
    audience === undefined ||
    expires_at === undefined
  ) {
    return undefined;
  }
  return { grant_id, challenge, node_id, audience, expires_at };
}
// The original ReadCredentialAt.
export function readCredentialAt(
  json: string,
  at: number
): DelegateSession | undefined {
  at = spaceAt(json, at);
  const names = ["session_id", "grant_id", "challenge", "expires_at"];
  const fields = objectFields(json, at, names);
  if (fields === undefined) {
    return undefined;
  }
  const session_id = memberString(fields[0], 32),
    grant_id = memberString(fields[1], 32),
    challenge = memberString(fields[2], 32),
    expires_at = memberInteger(fields[3]);
  if (
    session_id === undefined ||
    grant_id === undefined ||
    challenge === undefined ||
    expires_at === undefined
  ) {
    return undefined;
  }
  return { session_id, grant_id, challenge, expires_at };
}
// The original ReadOwnerRendezvous: pending owner data with one to sixteen
// read/write scopes; the grant_id stays unvalidated like the released reader.
export function readOwnerRendezvous(json: string): OwnerRendezvous | undefined {
  if (!wholeJson(json)) {
    return undefined;
  }
  const names = [
    "request_id",
    "grant_id",
    "account_id",
    "app_id",
    "node_id",
    "audience",
    "expires_at",
    "bot_id",
    "telegram_id",
    "client_id",
    "signing_key",
    "encryption_key",
    "challenge",
    "status",
    "scopes"
  ];
  const fields = objectFields(json, 0, names);
  if (fields === undefined) {
    return undefined;
  }
  const request_id = memberString(fields[0], 32),
    grant_id = memberString(fields[1], 32),
    account_id = memberString(fields[2], 64),
    app_id = memberString(fields[3], 64),
    node_id = memberString(fields[4], 64),
    audience = memberString(fields[5], audienceLimit),
    client_id = memberString(fields[9], 64),
    signing_key = memberString(fields[10], 64),
    encryption_key = memberString(fields[11], 2368),
    challenge = memberString(fields[12], 32),
    status = memberString(fields[13], 16);
  const expires_at = memberInteger(fields[6]),
    bot_id = memberInteger(fields[7]),
    telegram_id = memberInteger(fields[8]);
  if (
    request_id === undefined ||
    grant_id === undefined ||
    account_id === undefined ||
    app_id === undefined ||
    node_id === undefined ||
    audience === undefined ||
    expires_at === undefined ||
    bot_id === undefined ||
    telegram_id === undefined ||
    client_id === undefined ||
    signing_key === undefined ||
    encryption_key === undefined ||
    challenge === undefined ||
    status === undefined
  ) {
    return undefined;
  }
  const spans = arraySpans(fields[14] ?? "");
  if (spans === undefined || spans.length < 1 || spans.length > scopeLimit) {
    return undefined;
  }
  const scopeNames = ["collection", "read", "write"];
  const scopes: RequestedScope[] = [];
  for (let i = 0; i < spans.length; i++) {
    const values = objectFields(spans[i], 0, scopeNames);
    if (values === undefined) {
      return undefined;
    }
    const item_collection = memberString(values[0], 64),
      read = memberBoolean(values[1]),
      write = memberBoolean(values[2]);
    if (item_collection === undefined || read === undefined || write === undefined) {
      return undefined;
    }
    scopes.push({ collection: item_collection, read, write });
  }
  if (
    !lowerHex(request_id, 32) ||
    !lowerHex(account_id, 64) ||
    !namespace(app_id) ||
    !lowerHex(node_id, 64) ||
    !lowerHex(challenge, 32) ||
    !lineText(audience, audienceLimit)
  ) {
    return undefined;
  }
  return {
    request_id,
    grant_id,
    account_id,
    app_id,
    node_id,
    audience,
    expires_at,
    bot_id,
    telegram_id,
    client_id,
    signing_key,
    encryption_key,
    challenge,
    status,
    scopes
  };
}
// The original BuildClaimMessage: init_digest may be empty, leaving one blank
// final line, exactly like the released bytes.
export function buildClaimMessage(
  pending: PublicRendezvous,
  client_id: string,
  signing_key: string,
  encryption_key: string,
  init_digest: string
): string | undefined {
  if (
    !lowerHex(client_id, 64) ||
    !lowerHex(signing_key, 64) ||
    !lowerHex(encryption_key, 2368) ||
    (init_digest !== "" && !lowerHex(init_digest, 64)) ||
    !lowerHex(pending.request_id, 32) ||
    !namespace(pending.app_id) ||
    !lowerHex(pending.node_id, 64) ||
    !lineText(pending.audience, audienceLimit) ||
    !lowerHex(pending.challenge, 32) ||
    pending.expires_at <= 0
  ) {
    return undefined;
  }
  return (
    "mesh-rendezvous-claim-v1\n" +
    pending.request_id +
    "\n" +
    pending.app_id +
    "\n" +
    pending.node_id +
    "\n" +
    pending.audience +
    "\n" +
    pending.challenge +
    "\n" +
    pending.expires_at +
    "\n" +
    client_id +
    "\n" +
    signing_key +
    "\n" +
    encryption_key +
    "\n" +
    init_digest +
    "\n"
  );
}
// The original BuildClaimBody: raw init data stays untouched up to 16 KiB.
export function buildClaimBody(
  request_id: string,
  client_id: string,
  signing_key: string,
  encryption_key: string,
  raw_init_data: string,
  proof: string
): string | undefined {
  if (
    !lowerHex(request_id, 32) ||
    !lowerHex(client_id, 64) ||
    !lowerHex(signing_key, 64) ||
    !lowerHex(encryption_key, 2368) ||
    !lowerHex(proof, 128) ||
    byteLength(raw_init_data) > initDataLimit
  ) {
    return undefined;
  }
  return (
    "{" +
    textField("request_id", request_id) +
    "," +
    textField("client_id", client_id) +
    "," +
    textField("signing_key", signing_key) +
    "," +
    textField("encryption_key", encryption_key) +
    "," +
    textField("init_data", raw_init_data) +
    "," +
    textField("proof", proof) +
    "}"
  );
}
// The original ReadPublicRendezvous: grant_id is empty or 32 hex digits.
export function readPublicRendezvous(json: string): PublicRendezvous | undefined {
  if (!wholeJson(json)) {
    return undefined;
  }
  const names = [
    "request_id",
    "grant_id",
    "app_id",
    "node_id",
    "audience",
    "expires_at",
    "challenge",
    "status"
  ];
  const fields = objectFields(json, 0, names);
  if (fields === undefined) {
    return undefined;
  }
  const request_id = memberString(fields[0], 32),
    grant_id = memberString(fields[1], 32),
    app_id = memberString(fields[2], 64),
    node_id = memberString(fields[3], 64),
    audience = memberString(fields[4], audienceLimit),
    challenge = memberString(fields[6], 32),
    status = memberString(fields[7], 16),
    expires_at = memberInteger(fields[5]);
  if (
    request_id === undefined ||
    grant_id === undefined ||
    app_id === undefined ||
    node_id === undefined ||
    audience === undefined ||
    expires_at === undefined ||
    challenge === undefined ||
    status === undefined
  ) {
    return undefined;
  }
  if (
    !lowerHex(request_id, 32) ||
    (grant_id !== "" && !lowerHex(grant_id, 32)) ||
    !namespace(app_id) ||
    !lowerHex(node_id, 64) ||
    !lineText(audience, audienceLimit) ||
    !lowerHex(challenge, 32)
  ) {
    return undefined;
  }
  return {
    request_id,
    grant_id,
    app_id,
    node_id,
    audience,
    expires_at,
    challenge,
    status
  };
}

// The four released owner-authorization routes; anything else stays rejected.
export function ownerAuthorizationRoute(path: string): boolean {
  return (
    path === "/api/v1/authorization/requests" ||
    path === "/api/v1/authorization/cancel" ||
    path === "/api/v1/authorization/revoke" ||
    path === "/api/v1/telegram/account/bind"
  );
}
// The original TransactionValid over the transaction.zi wire fields.
export function transactionValid(transaction: SyncTransaction): boolean {
  return (
    hex64(transaction.account_id) &&
    plainText(transaction.app_id) &&
    hex64(transaction.device_key_id) &&
    hex64(transaction.tx_id) &&
    hex64(transaction.nonce) &&
    hex64(transaction.body_sha256_hex) &&
    transaction.expires_at > 0
  );
}
// The original BuildOwnerMessage: protocol v6 owner transaction bytes.
export function buildOwnerMessage(
  transaction: SyncTransaction,
  path: string
): string | undefined {
  if (!ownerAuthorizationRoute(path) || !transactionValid(transaction)) {
    return undefined;
  }
  return (
    "mesh-tx-v1\n6\n" +
    transaction.tx_id +
    "\n" +
    transaction.account_id +
    "\n" +
    transaction.app_id +
    "\n" +
    transaction.device_key_id +
    "\nPOST\n" +
    path +
    "\n" +
    transaction.body_sha256_hex +
    "\n" +
    transaction.nonce +
    "\n" +
    transaction.expires_at +
    "\n"
  );
}
// The original BuildOwnerHeader: the X-Mesh-Tx header JSON.
export function buildOwnerHeader(
  transaction: SyncTransaction,
  path: string,
  account_signature: string,
  device_signature: string
): string | undefined {
  if (
    !ownerAuthorizationRoute(path) ||
    !transactionValid(transaction) ||
    !lowerHex(account_signature, 4840) ||
    !lowerHex(device_signature, 128)
  ) {
    return undefined;
  }
  return (
    '{"protocol_version":6,' +
    textField("tx_id", transaction.tx_id) +
    "," +
    textField("account_id", transaction.account_id) +
    "," +
    textField("app_id", transaction.app_id) +
    "," +
    textField("device_key_id", transaction.device_key_id) +
    ',"method":"POST",' +
    textField("path", path) +
    "," +
    textField("body_sha256", transaction.body_sha256_hex) +
    "," +
    textField("nonce", transaction.nonce) +
    "," +
    numberField("expires_at", transaction.expires_at) +
    ',"signature_context":"mesh-tx-v1",' +
    textField("signature", account_signature) +
    "," +
    textField("device_signature", device_signature) +
    "}"
  );
}
// The original ServerNow: the login clock pair applies within one day.
export function serverNow(session: Session, now: number): number {
  if (
    session.serverTime <= 0 ||
    session.loginTime <= 0 ||
    now < session.loginTime ||
    now - session.loginTime > serverClockWindow
  ) {
    return now;
  }
  return session.serverTime + now - session.loginTime;
}
// The original CreateNonce over the injected random source.
function nonceValue(random: () => string | undefined): string | undefined {
  const value = random();
  return value !== undefined && hex64(value) ? value : undefined;
}

export interface OwnerHeaderOptions {
  session: Session;
  accountId: string;
  appId: string;
  device: Device;
  sign: Signer;
  now: number;
  random: () => string | undefined;
  path: string;
  body: string;
}
// The original AuthResult codes for the owner header preparation.
export type PreparedOwnerHeader =
  | { ok: true; transaction: SyncTransaction; header: string }
  | { ok: false; code: 3 | 5 };
// The original PrepareOwnerAuthorizationHeader: one tx id, one nonce, the body
// hash, the server clock, both signatures and the released header JSON.
export function prepareOwnerAuthorizationHeader(
  options: OwnerHeaderOptions
): PreparedOwnerHeader {
  const path = options.path,
    body = options.body;
  if (
    !ownerAuthorizationRoute(path) ||
    !body.length ||
    options.sign === undefined ||
    options.device.sign === undefined ||
    !hex64(options.device.keyId)
  ) {
    return { ok: false, code: 3 };
  }
  const txId = nonceValue(options.random);
  if (txId === undefined) {
    return { ok: false, code: 5 };
  }
  const nonce = nonceValue(options.random);
  if (nonce === undefined) {
    return { ok: false, code: 5 };
  }
  const hash = sha256(body);
  if (!hex64(hash)) {
    return { ok: false, code: 5 };
  }
  const effective = serverNow(options.session, options.now);
  if (effective <= 0 || effective > serverClockLimit) {
    return { ok: false, code: 5 };
  }
  const transaction: SyncTransaction = {
    account_id: options.accountId,
    app_id: options.appId,
    device_key_id: options.device.keyId,
    tx_id: txId,
    nonce,
    body_sha256_hex: hash,
    expires_at: effective + transactionExpiry
  };
  const message = buildOwnerMessage(transaction, path);
  if (message === undefined || byteLength(message) >= ownerMessageMax) {
    return { ok: false, code: 5 };
  }
  const accountSignature = options.sign(message);
  if (accountSignature === undefined || !lowerHex(accountSignature, 4840)) {
    return { ok: false, code: 5 };
  }
  const deviceSignature = options.device.sign(message);
  if (deviceSignature === undefined || !lowerHex(deviceSignature, 128)) {
    return { ok: false, code: 5 };
  }
  const header = buildOwnerHeader(transaction, path, accountSignature, deviceSignature);
  if (header === undefined || byteLength(header) >= ownerHeaderMax) {
    return { ok: false, code: 5 };
  }
  return { ok: true, transaction, header };
}
// The original PrepareGrantApproval: the immutable grant is signed once.
export type PreparedGrantApproval =
  { ok: true; body: string } | { ok: false; code: 3 | 5 };

export function prepareGrantApproval(
  accountId: string,
  appId: string,
  sign: Signer,
  grant: Grant
): PreparedGrantApproval {
  if (sign === undefined || grant.account_id !== accountId || grant.app_id !== appId) {
    return { ok: false, code: 3 };
  }
  const message = buildGrantMessage(grant);
  if (message === undefined) {
    return { ok: false, code: 5 };
  }
  const signature = sign(message);
  if (signature === undefined || !lowerHex(signature, 4840)) {
    return { ok: false, code: 5 };
  }
  const signed: Grant = {
    version: grant.version,
    account_id: grant.account_id,
    grant_id: grant.grant_id,
    request_id: grant.request_id,
    app_id: grant.app_id,
    client_id: grant.client_id,
    node_id: grant.node_id,
    audience: grant.audience,
    signing_key: grant.signing_key,
    encryption_key: grant.encryption_key,
    issued_at: grant.issued_at,
    not_before: grant.not_before,
    expires_at: grant.expires_at,
    nonce: grant.nonce,
    bot_id: grant.bot_id,
    telegram_id: grant.telegram_id,
    telegram_stars: grant.telegram_stars,
    scopes: grant.scopes,
    signature
  };
  const body = buildGrantBody(signed);
  if (body === undefined) {
    return { ok: false, code: 3 };
  }
  return { ok: true, body };
}

export interface OwnerAuthorizationOptions {
  origin: string;
  account: { accountId: string; clientId: string };
  appId: string;
  session: BoundSession;
  device: Device;
  sign: Signer;
  now: () => number;
  random: () => string | undefined;
  path: string;
  body: string;
  // Caller reply capacity for the owner reply (the original output buffer);
  // whole bytes from 1 to replyMax, defaulting to replyMax.
  maxBytes?: number;
}

export type OwnerAuthorizationResult =
  | { state: "pending"; stage: "registration" | "request" }
  | {
      state: "ready";
      scope: { origin: string; accountId: string; appId: string };
      status: number;
      body: string;
    }
  | { state: "cancelled" }
  | { state: "error"; code: AuthCode; transport: string };

export interface OwnerAuthorizationOperation {
  poll: () => OwnerAuthorizationResult;
  cancel: () => OwnerAuthorizationResult;
}

// One explicit owner-authorized request, ported from the original
// OwnerAuthorizationRequest: the device registers first on every call, then
// the signed owner header travels as X-Mesh-Tx over the bearer session.
export function startOwnerAuthorization(
  options: OwnerAuthorizationOptions,
  transport: Transport
): OwnerAuthorizationOperation {
  const origin = nodeOrigin(options.origin),
    appId = options.appId,
    body = options.body,
    path = options.path;
  const random = options.random,
    clock = options.now;
  const replyMax = options.maxBytes === undefined ? ownerReplyMax : options.maxBytes;
  const account = {
    accountId: options.account.accountId,
    clientId: options.account.clientId
  };
  const deviceKeyId = options.device.keyId,
    devicePublicKey = options.device.publicKey;
  const session: Session = {
    token: options.session.value.token,
    alias: options.session.value.alias,
    aliasKnown: options.session.value.aliasKnown,
    picture: options.session.value.picture,
    pictureKnown: options.session.value.pictureKnown,
    expiresIn: options.session.value.expiresIn,
    serverTime: options.session.value.serverTime,
    loginTime: options.session.value.loginTime,
    expiresAt: options.session.value.expiresAt
  };
  let accountSign: Signer | undefined = options.sign,
    deviceSign: DeviceSigner | undefined = options.device.sign;
  const now = clock();
  let stage: "registration" | "request" = "registration",
    id = 0;
  let final: OwnerAuthorizationResult | undefined;
  function fail(code: AuthCode, reason = ""): OwnerAuthorizationResult {
    accountSign = undefined;
    deviceSign = undefined;
    final = { state: "error", code, transport: reason };
    return final;
  }
  function send(request: Request) {
    const reply = transport.start(request);
    if (
      reply.state === "started" &&
      reply.id >= 1 &&
      reply.id <= 2147483647 &&
      Math.floor(reply.id) === reply.id
    ) {
      id = reply.id;
    } else {
      fail(6, reply.state === "error" ? reply.error : "protocol");
    }
  }
  function url(path: string): string | undefined {
    const target = origin + path;
    return target.length <= urlMax ? target : undefined;
  }
  function bearerHeaders(extra?: Header): Header[] {
    const headers: Header[] = [
      { name: "X-Mesh-User", value: account.accountId },
      { name: "X-Mesh-Client", value: account.clientId }
    ];
    if (extra !== undefined) {
      headers.push(extra);
    }
    headers.push(
      { name: "Authorization", value: "Bearer " + session.token },
      { name: "Accept", value: "application/json" },
      { name: "Content-Type", value: "application/json" }
    );
    return headers;
  }
  function gate(): number | undefined {
    const at = clock();
    return sessionValid(session, at) ? at : undefined;
  }
  function sendRegistration() {
    const at = gate();
    if (at === undefined) {
      return fail(7);
    }
    const value = nonceValue(random);
    if (value === undefined) {
      return fail(5);
    }
    const effective = serverNow(session, at);
    if (effective <= 0 || effective > serverClockLimit) {
      return fail(5);
    }
    const expiresAt = effective + transactionExpiry;
    const message =
      "mesh-device-registration-v1\n" +
      account.accountId +
      "\n" +
      appId +
      "\n" +
      deviceKeyId +
      "\n" +
      account.clientId +
      "\n" +
      devicePublicKey +
      "\n" +
      value +
      "\n" +
      expiresAt +
      "\n";
    if (byteLength(message) >= registrationMessageMax) {
      return fail(3);
    }
    const signature = accountSign !== undefined ? accountSign(message) : undefined;
    if (signature === undefined || !lowerHex(signature, 4840)) {
      return fail(5);
    }
    const request =
      '{"app_id":' +
      JSON.stringify(appId) +
      ',"device_key_id":' +
      JSON.stringify(deviceKeyId) +
      ',"client_id":' +
      JSON.stringify(account.clientId) +
      ',"public_key":' +
      JSON.stringify(devicePublicKey) +
      ',"nonce":' +
      JSON.stringify(value) +
      ',"expires_at":' +
      expiresAt +
      ',"signature":' +
      JSON.stringify(signature) +
      "}";
    if (byteLength(request) >= registrationBodyMax) {
      return fail(3);
    }
    const target = url(registrationPath);
    if (target === undefined) {
      return fail(1);
    }
    stage = "registration";
    send({
      url: target,
      method: "POST",
      headers: bearerHeaders(),
      body: request,
      timeout: requestTimeout,
      maxBytes: registrationReplyMax
    });
  }
  function sendRequest() {
    if (accountSign === undefined || deviceSign === undefined) {
      return fail(5);
    }
    const prepared = prepareOwnerAuthorizationHeader({
      session,
      accountId: account.accountId,
      appId,
      device: { keyId: deviceKeyId, publicKey: devicePublicKey, sign: deviceSign },
      sign: accountSign,
      now: clock(),
      random,
      path,
      body
    });
    if (!prepared.ok) {
      return fail(prepared.code);
    }
    const target = url(path);
    if (target === undefined) {
      return fail(1);
    }
    stage = "request";
    send({
      url: target,
      method: "POST",
      headers: bearerHeaders({ name: "X-Mesh-Tx", value: prepared.header }),
      body,
      timeout: requestTimeout,
      maxBytes: replyMax
    });
  }
  if (!origin) {
    fail(1);
  } else if (!isHex(account.accountId, 64)) {
    fail(2);
  } else if (
    !ownerAuthorizationRoute(options.path) ||
    !body.length ||
    !plainText(account.clientId) ||
    !plainText(appId) ||
    !isHex(deviceKeyId, 64) ||
    !isHex(devicePublicKey, 64)
  ) {
    fail(3);
  } else if (
    options.session.origin !== origin ||
    options.session.accountId !== account.accountId ||
    options.session.clientId !== account.clientId
  ) {
    fail(2);
  } else if (!sessionValid(session, now)) {
    fail(7);
  } else if (
    Math.floor(replyMax) !== replyMax ||
    replyMax < 1 ||
    replyMax > ownerReplyMax
  ) {
    fail(3);
  } else {
    sendRegistration();
  }
  function poll(): OwnerAuthorizationResult {
    if (final !== undefined) {
      return final;
    }
    const reply = transport.poll(id);
    if (reply.state === "pending") {
      return { state: "pending", stage };
    }
    id = 0;
    if (reply.state !== "done") {
      return fail(6, reply.state === "error" ? reply.error : "protocol");
    }
    if (stage === "registration") {
      if (reply.status < 200 || reply.status >= 300) {
        return fail(reply.status === 401 ? 7 : 6);
      }
      sendRequest();
      return final ?? { state: "pending", stage: "request" };
    }
    if (reply.status >= 200 && reply.status < 300) {
      accountSign = undefined;
      deviceSign = undefined;
      final = {
        state: "ready",
        scope: { origin, accountId: account.accountId, appId },
        status: reply.status,
        body: reply.body
      };
      return final;
    }
    return fail(reply.status === 401 ? 7 : 6);
  }
  function cancel(): OwnerAuthorizationResult {
    if (final !== undefined) {
      return final;
    }
    if (id) {
      transport.cancel(id);
    }
    id = 0;
    accountSign = undefined;
    deviceSign = undefined;
    final = { state: "cancelled" };
    return final;
  }
  return { poll, cancel };
}
