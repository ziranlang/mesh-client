// Remote sync events are transport independent. The host opens the WebSocket
// and returns one bounded JSON event through the injected receive callback;
// this module builds the event URL, parses the event, and preserves the
// original two-attempt lifetime with one fresh login after a rejected token
// (git.waozi.xyz/ziranlang/mesh-client 490dd30: events.zi, url.zi).
import { isHex } from "../bytes/hex";
import type { AuthCode } from "./auth";
import type { BoundSession } from "./login";
import { nodeOrigin } from "./origin";
import type { Session } from "./session";

export type EventKind = "invalid" | "ready" | "changed";

export interface RemoteEvent {
  kind: EventKind;
  serverVersion: number;
}
// One bounded receive attempt: ok mirrors the original transport result and
// status the HTTP-style status it reported. The returned body stays within
// 4,095 UTF-8 bytes, the original receive buffer bound.
export type EventReceiveResult = { ok: boolean; status: number; body: string };
export type ReceiveEvent = (url: string, token: string) => EventReceiveResult;
// A fresh explicit login for a cleared session; the returned session carries
// its locally computed expiry, like the original EnsureSession exchange.
export type EventLoginResult =
  { state: "ready"; session: Session } | { state: "error"; code: AuthCode };
export type EventLogin = () => EventLoginResult;

export interface EventOptions {
  origin: string;
  accountId: string;
  session: BoundSession;
  now: () => number;
  receive: ReceiveEvent;
  login: EventLogin;
}

export type EventResult =
  { state: "ready"; event: RemoteEvent } | { state: "error"; code: AuthCode };

const wsPath = "/api/v1/sync/ws";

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

function digitCode(code: number): boolean {
  return code >= 48 && code <= 57;
}

function hexCode(code: number): boolean {
  return digitCode(code) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
}

function readString(
  text: string,
  at: number
): { start: number; end: number; after: number; valid: boolean } {
  const invalid = { start: 0, end: 0, after: 0, valid: false };
  if (at < 0 || at >= text.length || text.charAt(at) !== '"') {
    return invalid;
  }
  const start = at + 1;
  let cursor = start;
  while (cursor < text.length) {
    const code = text.charCodeAt(cursor);
    if (code === 34) {
      return { start, end: cursor, after: cursor + 1, valid: true };
    }
    if (code < 32) {
      return invalid;
    }
    if (code === 92) {
      cursor++;
      if (cursor >= text.length) {
        return invalid;
      }
      const escaped = text.charCodeAt(cursor);
      if (escaped === 117) {
        for (let i = 0; i < 4; i++) {
          cursor++;
          if (cursor >= text.length || !hexCode(text.charCodeAt(cursor))) {
            return invalid;
          }
        }
      } else if (
        escaped !== 34 &&
        escaped !== 92 &&
        escaped !== 47 &&
        escaped !== 98 &&
        escaped !== 102 &&
        escaped !== 110 &&
        escaped !== 114 &&
        escaped !== 116
      ) {
        return invalid;
      }
    }
    cursor++;
  }
  return invalid;
}

function hexValue(code: number): number {
  if (code >= 48 && code <= 57) {
    return code - 48;
  }
  if (code >= 97 && code <= 102) {
    return code - 87;
  }
  if (code >= 65 && code <= 70) {
    return code - 55;
  }
  return -1;
}

function readHex4(text: string, at: number, end: number): number {
  if (at < 0 || at > end - 4) {
    return -1;
  }
  let value = 0;
  for (let i = 0; i < 4; i++) {
    const digit = hexValue(text.charCodeAt(at + i));
    if (digit < 0) {
      return -1;
    }
    value = value * 16 + digit;
  }
  return value;
}

function matchLiteral(text: string, at: number, literal: string): boolean {
  if (at < 0 || literal.length > text.length - at) {
    return false;
  }
  for (let i = 0; i < literal.length; i++) {
    if (text.charCodeAt(at + i) !== literal.charCodeAt(i)) {
      return false;
    }
  }
  return true;
}

function valueEnd(text: string, at: number, depth: number): number {
  const cursor = space(text, at);
  if (depth > 64 || cursor < 0 || cursor >= text.length) {
    return -1;
  }
  const code = text.charCodeAt(cursor);
  if (code === 34) {
    const span = readString(text, cursor);
    return span.valid ? span.after : -1;
  }
  if (code === 123 || code === 91) {
    const close = code === 123 ? 125 : 93;
    let next = space(text, cursor + 1);
    if (next < text.length && text.charCodeAt(next) === close) {
      return next + 1;
    }
    while (next < text.length) {
      if (code === 123) {
        const key = readString(text, next);
        if (!key.valid) {
          return -1;
        }
        next = space(text, key.after);
        if (next >= text.length || text.charCodeAt(next) !== 58) {
          return -1;
        }
        next++;
      }
      next = valueEnd(text, next, depth + 1);
      if (next < 0) {
        return -1;
      }
      next = space(text, next);
      if (next >= text.length) {
        return -1;
      }
      if (text.charCodeAt(next) === close) {
        return next + 1;
      }
      if (text.charCodeAt(next) !== 44) {
        return -1;
      }
      next = space(text, next + 1);
    }
    return -1;
  }
  if (matchLiteral(text, cursor, "true")) {
    return cursor + 4;
  }
  if (matchLiteral(text, cursor, "false")) {
    return cursor + 5;
  }
  if (matchLiteral(text, cursor, "null")) {
    return cursor + 4;
  }
  const number = readNumber(text, cursor);
  return number.valid ? number.after : -1;
}

function validJson(json: string): boolean {
  const end = valueEnd(json, 0, 0);
  return end >= 0 && space(json, end) === json.length;
}

function spanEquals(
  text: string,
  start: number,
  end: number,
  expected: string
): boolean {
  if (end - start !== expected.length) {
    return false;
  }
  for (let i = 0; i < expected.length; i++) {
    if (text.charCodeAt(start + i) !== expected.charCodeAt(i)) {
      return false;
    }
  }
  return true;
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
    if (cursor >= text.length || text.charCodeAt(cursor) !== 58) {
      return -1;
    }
    cursor = space(text, cursor + 1);
    if (spanEquals(text, key.start, key.end, name)) {
      return cursor;
    }
    cursor = valueEnd(text, cursor, 0);
    if (cursor < 0) {
      return -1;
    }
    cursor = space(text, cursor);
    if (cursor >= text.length || text.charCodeAt(cursor) !== 44) {
      return -1;
    }
    cursor = space(text, cursor + 1);
  }
  return -1;
}

function readNumber(
  text: string,
  at: number
): { value: number; after: number; valid: boolean } {
  const bad = { value: 0, after: 0, valid: false };
  let cursor = at,
    value = 0;
  if (cursor < 0 || cursor >= text.length) {
    return bad;
  }
  let negative = false;
  if (text.charAt(cursor) === "-") {
    negative = true;
    cursor++;
    if (cursor >= text.length) {
      return bad;
    }
  }
  if (text.charAt(cursor) === "0") {
    cursor++;
    if (cursor < text.length && digitCode(text.charCodeAt(cursor))) {
      return bad;
    }
  } else {
    const code = text.charCodeAt(cursor);
    if (code < 49 || code > 57) {
      return bad;
    }
    while (cursor < text.length && digitCode(text.charCodeAt(cursor))) {
      value = value * 10 + (text.charCodeAt(cursor) - 48);
      cursor++;
    }
  }
  if (cursor < text.length && text.charAt(cursor) === ".") {
    cursor++;
    if (cursor >= text.length || !digitCode(text.charCodeAt(cursor))) {
      return bad;
    }
    let scale = 0.1;
    while (cursor < text.length && digitCode(text.charCodeAt(cursor))) {
      value = value + (text.charCodeAt(cursor) - 48) * scale;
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
    if (cursor >= text.length || !digitCode(text.charCodeAt(cursor))) {
      return bad;
    }
    let exponent = 0;
    while (cursor < text.length && digitCode(text.charCodeAt(cursor))) {
      if (exponent > 30) {
        return bad;
      }
      exponent = exponent * 10 + (text.charCodeAt(cursor) - 48);
      if (exponent > 308) {
        return bad;
      }
      cursor++;
    }
    while (exponent > 0) {
      value = exponentNegative ? value / 10 : value * 10;
      exponent--;
    }
  }
  if (value > 1.7976931348623157e308) {
    return bad;
  }
  if (negative) {
    value = -value;
  }
  return { value, after: cursor, valid: true };
}

function fieldNumber(json: string, name: string, fallback: number): number {
  const at = fieldAt(json, 0, name);
  const number = at < 0 ? { value: 0, after: 0, valid: false } : readNumber(json, at);
  if (!number.valid || number.value < 0 || number.value > 9007199254740991) {
    return fallback;
  }
  return Math.trunc(number.value);
}
// Raw visible ASCII only: spaces, controls, non-ASCII bytes and backslash
// escapes all fail, exactly like the original field reader.
function fieldText(json: string, name: string, cap: number): string | undefined {
  if (cap < 1 || !validJson(json)) {
    return undefined;
  }
  const at = fieldAt(json, 0, name);
  if (at < 0) {
    return undefined;
  }
  const span = readString(json, at);
  if (!span.valid || span.end <= span.start || span.end - span.start >= cap) {
    return undefined;
  }
  let out = "";
  for (let i = span.start; i < span.end; i++) {
    const code = json.charCodeAt(i);
    if (code < 33 || code >= 127 || code === 92) {
      return undefined;
    }
    out += json.charAt(i);
  }
  return out;
}

// The node's event socket: the normalized origin with its scheme swapped to
// wss/ws and the sync path appended.
export function eventUrl(serverUrl: string): string | undefined {
  const origin = nodeOrigin(serverUrl);
  if (!origin) {
    return undefined;
  }
  let base = origin;
  while (base.length > 0 && base.charAt(base.length - 1) === "/") {
    base = base.slice(0, -1);
  }
  const joined = base + wsPath;
  if (joined.slice(0, 8) === "https://") {
    return "wss://" + joined.slice(8);
  }
  if (joined.slice(0, 7) === "http://") {
    return "ws://" + joined.slice(7);
  }
  return undefined;
}

// sync_ready and sync_changed events for one account; anything else, any
// malformed field, or another owner yields the invalid event.
export function parseRemoteEvent(json: string, accountId: string): RemoteEvent {
  const event: RemoteEvent = { kind: "invalid", serverVersion: 0 };
  if (!isHex(accountId, 64)) {
    return event;
  }
  const type = fieldText(json, "type", 32);
  const owner = fieldText(json, "user_id_hash", 65);
  if (type === undefined || owner === undefined || !isHex(owner, 64)) {
    return event;
  }
  for (let i = 0; i < 64; i++) {
    if (owner.charAt(i) !== accountId.charAt(i)) {
      return event;
    }
  }
  const version = fieldNumber(json, "server_version", -1);
  if (version < 0) {
    event.serverVersion = 0;
    return event;
  }
  event.serverVersion = version;
  if (type === "sync_ready") {
    event.kind = "ready";
  } else if (type === "sync_changed") {
    event.kind = "changed";
  }
  return event;
}

function tokenValid(session: Session, now: number): boolean {
  return session.token.length > 0 && session.expiresAt > now;
}

function zeroSession(): Session {
  return {
    token: "",
    alias: "",
    aliasKnown: false,
    picture: 0,
    pictureKnown: false,
    expiresIn: 0,
    serverTime: 0,
    loginTime: 0,
    expiresAt: 0
  };
}

// Waits for one remote event with the original lifetime: at most two receive
// attempts, one explicit fresh login after a 401 cleared the session, result
// 3 for an unusable event, 6 for any other failed receive, and 7 when the
// retry was rejected too. The bound session value is updated in place so the
// caller can persist the refreshed token.
export function waitForEvent(options: EventOptions): EventResult {
  const origin = nodeOrigin(options.origin),
    now = options.now();
  if (!origin || origin.length >= 512) {
    return { state: "error", code: 1 };
  }
  const url = eventUrl(origin);
  if (url === undefined) {
    return { state: "error", code: 1 };
  }
  if (!tokenValid(options.session.value, now)) {
    const refreshed = options.login();
    if (refreshed.state === "error") {
      return { state: "error", code: refreshed.code };
    }
    options.session.value = refreshed.session;
  }
  for (let attempt = 0; attempt < 2; attempt++) {
    const reply = options.receive(url, options.session.value.token);
    if (reply.ok && reply.status === 200) {
      const event = parseRemoteEvent(reply.body, options.accountId);
      if (event.kind === "invalid") {
        return { state: "error", code: 3 };
      }
      return { state: "ready", event };
    }
    if (reply.status !== 401) {
      return { state: "error", code: 6 };
    }
    options.session.value = zeroSession();
    if (attempt === 1) {
      return { state: "error", code: 7 };
    }
    const refreshed = options.login();
    if (refreshed.state === "error") {
      return { state: "error", code: refreshed.code };
    }
    options.session.value = refreshed.session;
  }
  return { state: "error", code: 7 };
}
