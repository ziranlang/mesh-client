// Resumable encrypted-record page downloads over the signed sync transaction
// from records.ts. The wire policy mirrors the mesh client used by Entity and
// Habits (git.waozi.xyz/ziranlang/mesh-client 490dd30: sync_flow.zi,
// async_sync.zi, sync.zi). The host owns account/node-scoped durable page
// state and atomically merges each accepted page before the cursor advances;
// this module keeps only protocol policy and never stores state. Legacy
// snapshot selectors are deliberately excluded from page requests: a page
// never replaces an entire local account.
import { byteLength, encodeUtf8 } from "../text/utf8";
import type { Signer } from "./auth";
import type { BoundSession, Transport } from "./login";
import { nodeOrigin } from "./origin";
import type { Session } from "./session";
import type {
  Device,
  DeviceSigner,
  RecordAccount,
  RecordCode,
  RecordOperation,
  RecordOptions,
  RegistrationHint
} from "./records";

// Host-persisted page state, scoped by the host to one account and node.
// The cursor is the raw JSON object last accepted by the node.
export interface SyncPageState {
  enabled: boolean;
  pending: boolean;
  cursor: string;
}

export interface RecordCursor {
  version: number;
  collection: string;
  id: string;
}
// Existing Mesh result numbers are part of the client contract.
export type SyncCode = RecordCode;
// Host callbacks: load the durable state, prepare the application body (the
// queued upload payload; zero maximum records during download-only pages),
// persist a state transition, and atomically merge one accepted response.
export interface SyncHost {
  load: (state: SyncPageState) => boolean;
  prepare: (maximumRecords: number) => string;
  save: (state: SyncPageState) => boolean;
  accept: (response: string, next: SyncPageState) => boolean;
}

export interface SyncOptions {
  origin: string;
  account: RecordAccount;
  appId: string;
  session: BoundSession;
  device: Device;
  sign: Signer;
  now: () => number;
  random: () => string | undefined;
  registered?: RegistrationHint;
  // Caller reply capacity for every page's sync reply (the original output
  // buffer): whole bytes from 1 to 5242880, default 5242880.
  maxBytes?: number;
  // Request body for the single-shot flow (host null); ignored when a host
  // prepares page bodies itself.
  body?: string;
}

export type SyncResult =
  | { state: "pending"; stage: "sync" }
  | {
      state: "ready";
      scope: { origin: string; accountId: string; appId: string };
      status: number;
      body: string;
      registration: RegistrationHint | null;
    }
  | { state: "cancelled" }
  | { state: "error"; code: SyncCode; transport: string };

export interface SyncOperation {
  poll: () => SyncResult;
  cancel: () => SyncResult;
}

const cursorMax = 8191,
  cursorFieldMax = 1023,
  pageSlack = 16384,
  depthMax = 64;
const defaultRecordLimit = 64,
  maximumRecordLimit = 200;
const maximumReplyBytes = 5242880;

// Raw JSON scanning with the original std semantics: positions are code
// units, values stay raw text (strings keep their quotes), duplicate keys
// keep their first value, containers validate to depth 64.
function space(text: string, at: number): number {
  let cursor = at;
  while (cursor >= 0 && cursor < text.length) {
    const code = text.charCodeAt(cursor);
    if (code !== 32 && code !== 9 && code !== 10 && code !== 13) {
      break;
    }
    cursor++;
  }
  return cursor;
}

function digit(code: number): boolean {
  return code >= 48 && code <= 57;
}

function hex(code: number): boolean {
  return digit(code) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
}

function literal(text: string, at: number, value: string): boolean {
  if (at < 0 || at + value.length > text.length) {
    return false;
  }
  for (let index = 0; index < value.length; index++) {
    if (text.charCodeAt(at + index) !== value.charCodeAt(index)) {
      return false;
    }
  }
  return true;
}

function readHex4(text: string, at: number, end: number): number {
  if (at < 0 || at > end - 4) {
    return -1;
  }
  let value = 0;
  for (let index = 0; index < 4; index++) {
    const code = text.charCodeAt(at + index);
    let nibble = -1;
    if (code >= 48 && code <= 57) {
      nibble = code - 48;
    } else if (code >= 65 && code <= 70) {
      nibble = code - 55;
    } else if (code >= 97 && code <= 102) {
      nibble = code - 87;
    }
    if (nibble < 0) {
      return -1;
    }
    value = value * 16 + nibble;
  }
  return value;
}

function readNumberAt(
  text: string,
  at: number
): { value: number; after: number; valid: boolean } {
  let cursor = at;
  if (cursor < 0 || cursor >= text.length) {
    return { value: 0, after: 0, valid: false };
  }
  let negative = false,
    value = 0;
  if (text.charAt(cursor) === "-") {
    negative = true;
    cursor++;
    if (cursor >= text.length) {
      return { value: 0, after: 0, valid: false };
    }
  }
  if (text.charAt(cursor) === "0") {
    cursor++;
    if (cursor < text.length && digit(text.charCodeAt(cursor))) {
      return { value: 0, after: 0, valid: false };
    }
  } else {
    if (text.charAt(cursor) < "1" || text.charAt(cursor) > "9") {
      return { value: 0, after: 0, valid: false };
    }
    while (cursor < text.length && digit(text.charCodeAt(cursor))) {
      value = value * 10 + (text.charCodeAt(cursor) - 48);
      cursor++;
    }
  }
  if (cursor < text.length && text.charAt(cursor) === ".") {
    cursor++;
    if (cursor >= text.length || !digit(text.charCodeAt(cursor))) {
      return { value: 0, after: 0, valid: false };
    }
    let scale = 0.1;
    while (cursor < text.length && digit(text.charCodeAt(cursor))) {
      value += (text.charCodeAt(cursor) - 48) * scale;
      scale *= 0.1;
      cursor++;
    }
  }
  if (
    cursor < text.length &&
    (text.charAt(cursor) === "e" || text.charAt(cursor) === "E")
  ) {
    cursor++;
    let exponentNegative = false;
    if (
      cursor < text.length &&
      (text.charAt(cursor) === "-" || text.charAt(cursor) === "+")
    ) {
      exponentNegative = text.charAt(cursor) === "-";
      cursor++;
    }
    if (cursor >= text.length || !digit(text.charCodeAt(cursor))) {
      return { value: 0, after: 0, valid: false };
    }
    let exponent = 0;
    while (cursor < text.length && digit(text.charCodeAt(cursor))) {
      if (exponent > 30) {
        return { value: 0, after: 0, valid: false };
      }
      exponent = exponent * 10 + (text.charCodeAt(cursor) - 48);
      if (exponent > 308) {
        return { value: 0, after: 0, valid: false };
      }
      cursor++;
    }
    while (exponent > 0) {
      if (exponentNegative) {
        value /= 10;
      } else {
        value *= 10;
      }
      exponent--;
    }
  }
  if (value > 1.7976931348623157e308) {
    return { value: 0, after: 0, valid: false };
  }
  if (negative) {
    value = -value;
  }
  return { value, after: cursor, valid: true };
}

function readString(
  text: string,
  at: number
): { start: number; end: number; after: number; valid: boolean } {
  const invalid = { start: 0, end: 0, after: 0, valid: false };
  if (at < 0 || at >= text.length || text.charAt(at) !== '"') {
    return invalid;
  }
  let cursor = at + 1;
  while (cursor < text.length) {
    const code = text.charCodeAt(cursor);
    if (code === 34) {
      return { start: at + 1, end: cursor, after: cursor + 1, valid: true };
    }
    if (code < 32) {
      return invalid;
    }
    if (code === 92) {
      cursor++;
      if (cursor >= text.length) {
        return invalid;
      }
      const escaped = text.charAt(cursor);
      if (escaped === "u") {
        for (let index = 0; index < 4; index++) {
          cursor++;
          if (cursor >= text.length || !hex(text.charCodeAt(cursor))) {
            return invalid;
          }
        }
      } else if (
        escaped !== '"' &&
        escaped !== "\\" &&
        escaped !== "/" &&
        escaped !== "b" &&
        escaped !== "f" &&
        escaped !== "n" &&
        escaped !== "r" &&
        escaped !== "t"
      ) {
        return invalid;
      }
    }
    cursor++;
  }
  return invalid;
}
// The decoded JSON string at `at`, escapes and surrogate pairs included;
// undefined when the value is not a string.
function decodeString(text: string, at: number): string | undefined {
  if (at < 0 || at >= text.length || text.charAt(at) !== '"') {
    return undefined;
  }
  let out = "",
    cursor = at + 1;
  while (cursor < text.length) {
    const code = text.charCodeAt(cursor);
    if (code === 34) {
      return out;
    }
    if (code < 32) {
      return undefined;
    }
    if (code === 92) {
      cursor++;
      if (cursor >= text.length) {
        return undefined;
      }
      const escaped = text.charAt(cursor);
      let codepoint = escaped.charCodeAt(0);
      if (escaped === "u") {
        codepoint = readHex4(text, cursor + 1, text.length);
        if (codepoint < 0) {
          return undefined;
        }
        cursor += 4;
        if (
          codepoint >= 55296 &&
          codepoint <= 56319 &&
          cursor + 6 <= text.length &&
          text.charCodeAt(cursor + 1) === 92 &&
          text.charAt(cursor + 2) === "u"
        ) {
          const low = readHex4(text, cursor + 3, text.length);
          if (low >= 56320 && low <= 57343) {
            codepoint = 65536 + (codepoint - 55296) * 1024 + (low - 56320);
            cursor += 6;
          }
        }
        if (codepoint >= 55296 && codepoint <= 57343) {
          codepoint = 65533;
        }
      } else if (escaped === "b") {
        codepoint = 8;
      } else if (escaped === "f") {
        codepoint = 12;
      } else if (escaped === "n") {
        codepoint = 10;
      } else if (escaped === "r") {
        codepoint = 13;
      } else if (escaped === "t") {
        codepoint = 9;
      } else if (escaped !== '"' && escaped !== "\\" && escaped !== "/") {
        return undefined;
      }
      out += String.fromCharCode(codepoint);
    } else {
      out += text.charAt(cursor);
    }
    cursor++;
  }
  return undefined;
}

function valueEnd(text: string, at: number, depth: number): number {
  let cursor = space(text, at);
  if (depth > depthMax || cursor < 0 || cursor >= text.length) {
    return -1;
  }
  const first = text.charAt(cursor);
  if (first === '"') {
    const span = readString(text, cursor);
    return span.valid ? span.after : -1;
  }
  if (first === "{" || first === "[") {
    const object = first === "{",
      close = object ? "}" : "]";
    cursor = space(text, cursor + 1);
    if (cursor < text.length && text.charAt(cursor) === close) {
      return cursor + 1;
    }
    while (cursor < text.length) {
      if (object) {
        const key = readString(text, cursor);
        if (!key.valid) {
          return -1;
        }
        cursor = space(text, key.after);
        if (cursor >= text.length || text.charAt(cursor) !== ":") {
          return -1;
        }
        cursor++;
      }
      cursor = valueEnd(text, cursor, depth + 1);
      if (cursor < 0) {
        return -1;
      }
      cursor = space(text, cursor);
      if (cursor >= text.length) {
        return -1;
      }
      if (text.charAt(cursor) === close) {
        return cursor + 1;
      }
      if (text.charAt(cursor) !== ",") {
        return -1;
      }
      cursor = space(text, cursor + 1);
    }
    return -1;
  }
  if (literal(text, cursor, "true")) {
    return cursor + 4;
  }
  if (literal(text, cursor, "false")) {
    return cursor + 5;
  }
  if (literal(text, cursor, "null")) {
    return cursor + 4;
  }
  const number = readNumberAt(text, cursor);
  return number.valid ? number.after : -1;
}

function fieldAt(text: string, objectAt: number, name: string): number {
  let cursor = space(text, objectAt);
  if (cursor < 0 || cursor >= text.length || text.charAt(cursor) !== "{") {
    return -1;
  }
  cursor = space(text, cursor + 1);
  while (cursor < text.length && text.charAt(cursor) !== "}") {
    const key = readString(text, cursor);
    if (!key.valid) {
      return -1;
    }
    cursor = space(text, key.after);
    if (cursor >= text.length || text.charAt(cursor) !== ":") {
      return -1;
    }
    cursor = space(text, cursor + 1);
    if (key.end - key.start === name.length) {
      let equal = true;
      for (let index = 0; index < name.length; index++) {
        if (text.charCodeAt(key.start + index) !== name.charCodeAt(index)) {
          equal = false;
          break;
        }
      }
      if (equal) {
        return cursor;
      }
    }
    cursor = valueEnd(text, cursor, 0);
    if (cursor < 0) {
      return -1;
    }
    cursor = space(text, cursor);
    if (cursor >= text.length || text.charAt(cursor) !== ",") {
      return -1;
    }
    cursor = space(text, cursor + 1);
  }
  return -1;
}
// The raw JSON value of one top-level field; empty when absent or malformed.
function rawField(text: string, name: string): string {
  const at = fieldAt(text, 0, name);
  if (at < 0) {
    return "";
  }
  const end = valueEnd(text, at, 0);
  if (end <= at) {
    return "";
  }
  return text.slice(at, end);
}

function arrayCount(text: string, at: number): number {
  let cursor = space(text, at);
  if (cursor < 0 || cursor >= text.length || text.charAt(cursor) !== "[") {
    return -1;
  }
  cursor = space(text, cursor + 1);
  if (cursor < text.length && text.charAt(cursor) === "]") {
    return 0;
  }
  let count = 0;
  while (cursor < text.length) {
    cursor = valueEnd(text, cursor, 0);
    if (cursor < 0) {
      return -1;
    }
    count++;
    cursor = space(text, cursor);
    if (cursor >= text.length) {
      return -1;
    }
    if (text.charAt(cursor) === "]") {
      return count;
    }
    if (text.charAt(cursor) !== ",") {
      return -1;
    }
    cursor = space(text, cursor + 1);
    if (cursor >= text.length || text.charAt(cursor) === "]") {
      return -1;
    }
  }
  return -1;
}

function completeValue(text: string): boolean {
  const end = valueEnd(text, 0, 0);
  return end >= 0 && space(text, end) === text.length;
}
// Integer versions: integral, non-negative, within the exact float64 range.
function integerVersion(text: string, at: number): number | undefined {
  const number = readNumberAt(text, at);
  if (
    !number.valid ||
    number.value < 0 ||
    number.value > 9007199254740991 ||
    Math.floor(number.value) !== number.value
  ) {
    return undefined;
  }
  return number.value;
}

function decodedField(text: string, name: string): string | undefined {
  const at = fieldAt(text, 0, name);
  if (at < 0) {
    return undefined;
  }
  return decodeString(text, at);
}

// The saved cursor object: integer version, non-empty bounded collection/id.
export function parseRecordCursor(text: string): RecordCursor | undefined {
  if (text.length === 0 || text.charAt(0) !== "{") {
    return undefined;
  }
  const version = integerVersion(text, fieldAt(text, 0, "version"));
  if (version === undefined) {
    return undefined;
  }
  const collection = decodedField(text, "collection"),
    id = decodedField(text, "id");
  if (
    collection === undefined ||
    id === undefined ||
    collection.length === 0 ||
    id.length === 0
  ) {
    return undefined;
  }
  if (byteLength(collection) > cursorFieldMax || byteLength(id) > cursorFieldMax) {
    return undefined;
  }
  return { version, collection, id };
}

function compareText(left: string, right: string): number {
  const first = encodeUtf8(left),
    second = encodeUtf8(right);
  let index = 0;
  while (index < first.length && index < second.length) {
    if (first[index] < second[index]) {
      return -1;
    }
    if (first[index] > second[index]) {
      return 1;
    }
    index++;
  }
  if (first.length === second.length) {
    return 0;
  }
  return first.length < second.length ? -1 : 1;
}
// Page order: version, then collection, then id; strictly after.
export function cursorAfter(next: RecordCursor, previous: RecordCursor): boolean {
  if (next.version !== previous.version) {
    return next.version > previous.version;
  }
  const collection = compareText(next.collection, previous.collection);
  if (collection !== 0) {
    return collection > 0;
  }
  return compareText(next.id, previous.id) > 0;
}

// A saved cursor behind the request's since_server_version is left from a
// download that began at an earlier position. The node refuses a cursor
// before since, so every page request would fail; the download starts again
// at the request's position instead. True when the cursor was dropped.
export function restartStaleSyncPage(body: string, state: SyncPageState): boolean {
  const since = integerVersion(body, fieldAt(body, 0, "since_server_version"));
  let stale = false;
  if (state.cursor.length > 0 && since !== undefined) {
    const saved = parseRecordCursor(state.cursor);
    stale = saved !== undefined && saved.version < since;
  }
  if (!stale) {
    return false;
  }
  state.pending = false;
  state.cursor = "";
  return true;
}

// The page request copies the application's known fields in the original
// order, bounds record_limit to three decimal digits, and excludes every
// selector outside the list. `downloadOnly` empties the upload payload: a
// continuation page never uploads queued records. The saved cursor must be a
// complete record cursor and is appended raw. Undefined on invalid input or
// when the request exceeds the original body-plus-slack budget.
const pageFields: string[] = [
  "protocol_version",
  "app_id",
  "user_id_hash",
  "client_id",
  "since_server_version",
  "client_clock",
  "client_capabilities",
  "encrypted_records",
  "public_id",
  "include_metadata",
  "record_encoding"
];

export function buildSyncPageRequest(
  body: string,
  state: SyncPageState,
  limit: number,
  downloadOnly = false
): string | undefined {
  const end = valueEnd(body, 0, 0);
  if (
    end < 0 ||
    space(body, end) !== body.length ||
    Math.floor(limit) !== limit ||
    limit < 1 ||
    limit > maximumRecordLimit
  ) {
    return undefined;
  }
  let request = '{"encrypted_records_only":true,"record_limit":';
  if (limit >= 100) {
    request += String.fromCharCode(48 + Math.floor(limit / 100));
  }
  if (limit >= 10) {
    request += String.fromCharCode(48 + (Math.floor(limit / 10) % 10));
  }
  request += String.fromCharCode(48 + (limit % 10));
  for (let index = 0; index < pageFields.length; index++) {
    let value = rawField(body, pageFields[index]);
    if (pageFields[index] === "encrypted_records" && downloadOnly) {
      value = "[]";
    }
    if (value.length > 0) {
      request += ',"' + pageFields[index] + '":';
      request += value;
    }
  }
  const cursor = state.cursor;
  if (cursor.length > 0) {
    if (
      parseRecordCursor(cursor) === undefined ||
      valueEnd(cursor, 0, 0) !== cursor.length
    ) {
      return undefined;
    }
    request += ',"record_cursor":';
    request += cursor;
  }
  request += "}";
  if (byteLength(request) > byteLength(body) + pageSlack) {
    return undefined;
  }
  return request;
}

// Validate one page response against the request body and the accepted state;
// the returned next state stays separate until the host commits the page, so
// a rejected or interrupted merge cannot skip records. Undefined on reject.
export function acceptSyncResponse(
  body: string,
  response: string,
  state: SyncPageState,
  limit: number
): SyncPageState | undefined {
  if (
    response.length === 0 ||
    !completeValue(response) ||
    Math.floor(limit) !== limit ||
    limit < 1 ||
    limit > maximumRecordLimit
  ) {
    return undefined;
  }
  const next: SyncPageState = {
    enabled: state.enabled,
    pending: state.pending,
    cursor: state.cursor
  };
  const marker = rawField(response, "encrypted_records_only");
  if (!state.enabled) {
    return marker !== "true" ? next : undefined;
  }
  if (marker !== "true" || rawField(response, "protocol_version") !== "6") {
    return undefined;
  }
  const since = integerVersion(body, fieldAt(body, 0, "since_server_version"));
  const server = integerVersion(response, fieldAt(response, 0, "server_version"));
  if (since === undefined || server === undefined || server < since) {
    return undefined;
  }
  const changes = fieldAt(response, 0, "changes");
  if (changes < 0 || response.charAt(changes) !== "{") {
    return undefined;
  }
  const recordsAt = fieldAt(response, changes, "encrypted_records");
  // Mesh's released response omits an empty encrypted-record array.
  // An absent array is empty; a present value must still be an array.
  let recordCount = 0;
  if (recordsAt >= 0) {
    if (response.charAt(recordsAt) !== "[") {
      return undefined;
    }
    recordCount = arrayCount(response, recordsAt);
  }
  if (recordCount > limit) {
    return undefined;
  }
  const complete = rawField(response, "changes_complete");
  const cursor = rawField(response, "record_cursor");
  const hasPrevious = state.cursor.length > 0;
  const previous = hasPrevious ? parseRecordCursor(state.cursor) : undefined;
  if (hasPrevious && (previous === undefined || server < previous.version)) {
    return undefined;
  }
  if (complete === "true") {
    if (cursor.length > 0 && cursor !== "null") {
      return undefined;
    }
    next.pending = false;
    next.cursor = "";
    return next;
  }
  const following = parseRecordCursor(cursor);
  if (
    complete !== "false" ||
    recordCount === 0 ||
    following === undefined ||
    following.version < since ||
    following.version > server ||
    (hasPrevious && previous !== undefined && !cursorAfter(following, previous)) ||
    byteLength(cursor) > cursorMax
  ) {
    return undefined;
  }
  next.pending = true;
  next.cursor = cursor;
  return next;
}

// One explicit resumable flow. Each page is one signed records transaction
// started through the injected starter, so no HTTP binding is hidden here.
// Polling advances the current page; a committed page that expects more
// records starts the next one. A null host is the original single-shot
// request: options.body is sent as one signed transaction with no paging.
// No timer, retry beyond the original recovery, login, account selection or
// persistence is hidden in this module.
export function startSync(
  options: SyncOptions,
  host: SyncHost | null,
  start: (options: RecordOptions, transport: Transport) => RecordOperation,
  transport: Transport
): SyncOperation {
  const origin = nodeOrigin(options.origin),
    appId = options.appId;
  const flow: SyncHost | null = host;
  // One immutable snapshot taken before any byte is sent; signer references
  // are released on every terminal path.
  const account: RecordAccount = {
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
  const bound: BoundSession = {
    origin: options.session.origin,
    accountId: options.session.accountId,
    clientId: options.session.clientId,
    value: session
  };
  const given = options.registered;
  let registeredHint: RegistrationHint | undefined;
  if (given === undefined) {
    registeredHint = undefined;
  } else {
    registeredHint = {
      server: given.server,
      account: given.account,
      app: given.app,
      client: given.client,
      device: given.device,
      publicKey: given.publicKey,
      expiresAt: given.expiresAt
    };
  }
  let sign: Signer | undefined = options.sign,
    deviceSign: DeviceSigner | undefined = options.device.sign;
  const now = options.now,
    random = options.random;
  const appBody = options.body === undefined ? "" : options.body;
  const replyBytes = options.maxBytes;
  const state: SyncPageState = { enabled: false, pending: false, cursor: "" };
  let recordLimit = defaultRecordLimit,
    downloadOnly = false,
    transferRetries = 0;
  let registration: RegistrationHint | null = null;
  let page: RecordOperation | undefined,
    pageBody = "";
  let final: SyncResult | undefined;
  function fail(code: SyncCode, transportError = ""): SyncResult {
    sign = undefined;
    deviceSign = undefined;
    final = { state: "error", code, transport: transportError };
    return final;
  }
  function pageOptions(body: string): RecordOptions | undefined {
    if (sign === undefined || deviceSign === undefined) {
      return undefined;
    }
    const device: Device = {
      keyId: deviceKeyId,
      publicKey: devicePublicKey,
      sign: deviceSign
    };
    return {
      origin,
      account,
      appId,
      session: bound,
      device,
      sign,
      now,
      random,
      body,
      registered: registeredHint,
      maxBytes: replyBytes
    };
  }
  function beginPage() {
    const prepared =
      flow === null ? appBody : flow.prepare(downloadOnly ? 0 : recordLimit);
    if (prepared.length === 0) {
      return fail(3);
    }
    if (flow !== null && state.enabled) {
      restartStaleSyncPage(prepared, state);
      const built = buildSyncPageRequest(prepared, state, recordLimit, downloadOnly);
      if (built === undefined) {
        return fail(3);
      }
      pageBody = built;
    } else {
      pageBody = prepared;
    }
    const next = pageOptions(pageBody);
    if (next === undefined) {
      return fail(5);
    }
    page = start(next, transport);
  }
  function pageFailed(code: SyncCode, transportError: string): SyncResult {
    // Capacity and transport recovery are paged-flow behavior; a single-shot
    // request ends with the page's own result.
    if (flow !== null && code === 6) {
      if (transportError === "size") {
        if (!state.enabled) {
          const next: SyncPageState = {
            enabled: true,
            pending: true,
            cursor: state.cursor
          };
          if (!flow.save(next)) {
            return fail(3);
          }
          state.enabled = true;
          state.pending = true;
          downloadOnly = true;
          beginPage();
          return final ?? { state: "pending", stage: "sync" };
        }
        if (recordLimit > 1) {
          recordLimit = Math.floor(recordLimit / 2);
          beginPage();
          return final ?? { state: "pending", stage: "sync" };
        }
      } else if (transferRetries < 2) {
        transferRetries++;
        beginPage();
        return final ?? { state: "pending", stage: "sync" };
      }
    }
    return fail(code, transportError);
  }
  function pageReady(
    status: number,
    body: string,
    hint: RegistrationHint | null
  ): SyncResult {
    // RememberRegistration: the freshest registration is reused by the next
    // page of this operation; a page without one clears the cache so the
    // next page registers again, like the original.
    if (hint !== null) {
      registration = hint;
      registeredHint = hint;
    } else {
      registeredHint = undefined;
    }
    if (flow === null) {
      sign = undefined;
      deviceSign = undefined;
      final = {
        state: "ready",
        scope: { origin, accountId: account.accountId, appId },
        status,
        body,
        registration
      };
      return final;
    }
    const accepted = acceptSyncResponse(pageBody, body, state, recordLimit);
    if (accepted === undefined) {
      return fail(3);
    }
    // The host merges atomically; the cursor advances only afterwards.
    if (!flow.accept(body, accepted)) {
      return fail(3);
    }
    state.enabled = accepted.enabled;
    state.pending = accepted.pending;
    state.cursor = accepted.cursor;
    transferRetries = 0;
    if (accepted.pending) {
      downloadOnly = true;
      beginPage();
      return final ?? { state: "pending", stage: "sync" };
    }
    sign = undefined;
    deviceSign = undefined;
    final = {
      state: "ready",
      scope: { origin, accountId: account.accountId, appId },
      status,
      body,
      registration
    };
    return final;
  }
  // The reply capacity is validated before anything starts, like the
  // original's output check; invalid capacities end with result 3.
  if (
    replyBytes !== undefined &&
    (Math.floor(replyBytes) !== replyBytes ||
      replyBytes < 1 ||
      replyBytes > maximumReplyBytes)
  ) {
    fail(3);
  } else if (flow === null) {
    if (appBody.length === 0) {
      fail(3);
    } else {
      beginPage();
    }
  } else if (!flow.load(state)) {
    fail(3);
  } else {
    downloadOnly = state.enabled && state.pending;
    beginPage();
  }
  function poll(): SyncResult {
    if (final !== undefined) {
      return final;
    }
    if (page === undefined) {
      return fail(6, "protocol");
    }
    const result = page.poll();
    if (result.state === "pending") {
      return { state: "pending", stage: "sync" };
    }
    if (result.state === "cancelled") {
      return cancel();
    }
    if (result.state === "error") {
      return pageFailed(result.code, result.transport);
    }
    return pageReady(result.status, result.body, result.registration);
  }
  function cancel(): SyncResult {
    if (final !== undefined) {
      return final;
    }
    if (page !== undefined) {
      page.cancel();
    }
    sign = undefined;
    deviceSign = undefined;
    final = { state: "cancelled" };
    return final;
  }
  return { poll, cancel };
}
