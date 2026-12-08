// Rewards an account claims from its node, such as a game's secret chest.
// The node keeps the catalog and gives each reward to an account once: a
// client names only the reward, never an amount, and reads back whether this
// claim credited it. Claiming again is safe and credits nothing. The wire
// values mirror the mesh client used by Entity and Habits
// (git.waozi.xyz/ziranlang/mesh-client 490dd30: rewards.zi with the bearer
// request lifetime from client.zi and async_client.zi).
import { challengePath, prepareLogin } from "./auth";
import type { AuthCode, Identity, Signer } from "./auth";
import { acceptLogin } from "./session";
import type { Session } from "./session";
import type { BoundSession, Transport } from "./login";
import type { Header, Request } from "../http/text";
import { isHex } from "../bytes/hex";
import { nodeOrigin } from "./origin";

const rewardsPath = "/api/v1/rewards",
  loginPath = "/api/v1/sync/login";
const jsonAccept = "application/json",
  defaultTimeout = 15000;
// The original pending claim keeps the node's answer in a 1,024-byte buffer.
const defaultReplyMax = 1023,
  challengeReplyMax = 4095,
  loginReplyMax = 8191;

export type RewardCode = AuthCode;

export interface RewardScope {
  readonly origin: string;
  readonly accountId: string;
  readonly clientId: string;
}

export interface RewardOptions {
  origin: string;
  identity: Identity;
  session: BoundSession;
  sign: Signer;
  now: () => number;
  timeout?: number;
  maxBytes?: number;
}

export interface RewardClaim {
  // Dew in integer millionths: what the reward gives, and the account's
  // balance after the claim.
  units: number;
  balance: number;
  // Whether this claim credited the account; false when it had the reward.
  credited: boolean;
}

export type RewardStage = "challenge" | "login" | "bearer";
export type RewardResult =
  | { state: "pending"; stage: RewardStage }
  | {
      state: "ready";
      scope: RewardScope;
      status: number;
      claim: RewardClaim;
      body: string;
    }
  | { state: "cancelled"; scope: RewardScope; code: 6 }
  | { state: "error"; scope: RewardScope; code: RewardCode; transport: string };

export interface RewardOperation {
  poll: () => RewardResult;
  cancel: () => RewardResult;
}

function digitUpper(digit: number): string {
  return String.fromCharCode(digit < 10 ? 48 + digit : 55 + digit);
}

// The original JSON writer escapes quote and backslash, names the five short
// control escapes, and uses upper-case digits for other control bytes.
function quote(text: string): string {
  let out = '"';
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code === 34 || code === 92) {
      out += "\\" + text.charAt(i);
    } else if (code === 8) {
      out += "\\b";
    } else if (code === 12) {
      out += "\\f";
    } else if (code === 10) {
      out += "\\n";
    } else if (code === 13) {
      out += "\\r";
    } else if (code === 9) {
      out += "\\t";
    } else if (code < 32) {
      out += "\\u00" + digitUpper(code >>> 4) + digitUpper(code & 15);
    } else {
      out += text.charAt(i);
    }
  }
  return out + '"';
}

// A reward name as the node accepts one: 1 to 64 letters, digits, '.', '_',
// ':' or '-'.
export function rewardNameValid(reward: string): boolean {
  if (reward.length < 1 || reward.length > 64) {
    return false;
  }
  for (let i = 0; i < reward.length; i++) {
    const code = reward.charCodeAt(i);
    const letter = (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
    const digit = code >= 48 && code <= 57;
    const mark = code === 46 || code === 95 || code === 58 || code === 45;
    if (!letter && !digit && !mark) {
      return false;
    }
  }
  return true;
}

// The claim's request body, {"reward":"…"}; undefined for a name the node
// refuses.
export function buildRewardBody(reward: string): string | undefined {
  if (!rewardNameValid(reward)) {
    return undefined;
  }
  return '{"reward":' + quote(reward) + "}";
}

// Raw JSON scanning with the original std semantics: positions are code
// units, member lookup matches unescaped ASCII names, duplicate keys keep
// their first value, and a value must end where trailing whitespace does.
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
// The four hex digits at `at`, or -1.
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
// The first byte after the complete JSON value at `at`, or -1.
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
// Position of the first member value with the unescaped ASCII name, or -1.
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
// The original std number parser: digit and exponent loops accumulate in
// float64 and overflow is rejected rather than handed out as valid.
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
// Non-negative integers within double precision; fractions truncate like the
// original cast, and anything else falls back.
function fieldNumber(json: string, name: string, fallback: number): number {
  const at = fieldAt(json, 0, name);
  const number = at < 0 ? { value: 0, after: 0, valid: false } : readNumber(json, at);
  if (!number.valid || number.value < 0 || number.value > 9007199254740991) {
    return fallback;
  }
  return Math.trunc(number.value);
}

// The node's answer to a claim, {"reward","units","credited","balance"};
// undefined for anything the original parser refuses.
export function parseRewardClaim(json: string): RewardClaim | undefined {
  if (!validJson(json)) {
    return undefined;
  }
  const units = fieldNumber(json, "units", -1);
  const balance = fieldNumber(json, "balance", -1);
  if (units <= 0 || balance < 0) {
    return undefined;
  }
  const credited = json.indexOf('"credited":true') >= 0;
  if (!credited && json.indexOf('"credited":false') < 0) {
    return undefined;
  }
  return { units, balance, credited };
}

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

function integer(value: number, min: number, max: number): boolean {
  return value >= min && value <= max && Math.floor(value) === value;
}
// The original bearer gate: a non-empty token whose local expiry is ahead.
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

const zeroClaim: RewardClaim = { units: 0, balance: 0, credited: false };

export function startRewardClaim(
  options: RewardOptions,
  reward: string,
  transport: Transport
): RewardOperation {
  const origin = nodeOrigin(options.origin);
  const identity: Identity = {
    accountId: options.identity.accountId,
    publicKey: options.identity.publicKey,
    clientId: options.identity.clientId,
    restore: options.identity.restore
  };
  const scope: RewardScope = {
    origin,
    accountId: identity.accountId,
    clientId: identity.clientId
  };
  const timeout = options.timeout ?? defaultTimeout,
    maxBytes = options.maxBytes ?? defaultReplyMax;
  const now = options.now();
  const body = buildRewardBody(reward);
  let sign: Signer | undefined = options.sign;
  let id = 0,
    stage: RewardStage = "challenge",
    retries = 0;
  let final: RewardResult | undefined;
  function fail(code: RewardCode, reason = ""): RewardResult {
    sign = undefined;
    final = { state: "error", scope, code, transport: reason };
    return final;
  }
  function send(outgoing: Request) {
    const reply = transport.start(outgoing);
    if (
      reply.state === "started" &&
      reply.id >= 1 &&
      reply.id <= 2147483647 &&
      Math.floor(reply.id) === reply.id
    ) {
      id = reply.id;
    } else {
      fail(
        stage === "challenge" ? 4 : 6,
        reply.state === "error" ? reply.error : "protocol"
      );
    }
  }
  function clearSession() {
    options.session.value = zeroSession();
  }
  function startChallenge() {
    clearSession();
    const path = challengePath(identity.accountId);
    if (path === undefined) {
      fail(2);
      return;
    }
    stage = "challenge";
    send({
      url: origin + path,
      method: "GET",
      headers: [{ name: "Accept", value: jsonAccept }],
      body: "",
      timeout,
      maxBytes: challengeReplyMax
    });
  }
  function startBearer() {
    if (body === undefined) {
      fail(3);
      return;
    }
    stage = "bearer";
    const headers: Header[] = [
      { name: "X-Mesh-User", value: identity.accountId },
      { name: "X-Mesh-Client", value: identity.clientId },
      { name: "Authorization", value: "Bearer " + options.session.value.token },
      { name: "Accept", value: jsonAccept }
    ];
    headers.push({ name: "Content-Type", value: jsonAccept });
    send({
      url: origin + rewardsPath,
      method: "POST",
      headers,
      body,
      timeout,
      maxBytes
    });
  }
  function poll(): RewardResult {
    if (final !== undefined) {
      return final;
    }
    const reply = transport.poll(id);
    if (reply.state === "pending") {
      return { state: "pending", stage };
    }
    id = 0;
    if (reply.state !== "done") {
      return fail(
        stage === "challenge" ? 4 : 6,
        reply.state === "error" ? reply.error : "protocol"
      );
    }
    if (stage === "challenge") {
      if (reply.status !== 200) {
        return fail(reply.status === 401 ? 7 : 4);
      }
      if (sign === undefined) {
        return fail(5);
      }
      const prepared = prepareLogin(identity, reply.body, sign);
      sign = undefined;
      if (!prepared.ok) {
        return fail(prepared.code);
      }
      stage = "login";
      send({
        url: origin + loginPath,
        method: "POST",
        headers: prepared.headers,
        body: prepared.body,
        timeout,
        maxBytes: loginReplyMax
      });
      return final ?? { state: "pending", stage };
    }
    if (stage === "login") {
      const accepted = acceptLogin(reply.status, reply.body, now);
      if (accepted.state === "error") {
        return fail(accepted.code);
      }
      options.session.value = accepted.session;
      startBearer();
      return final ?? { state: "pending", stage };
    }
    if (reply.status >= 200 && reply.status < 300) {
      // A finished claim the node answered fills the claim; an answer the
      // original parser refuses leaves it zeroed.
      const claim = parseRewardClaim(reply.body) ?? zeroClaim;
      sign = undefined;
      final = { state: "ready", scope, status: reply.status, claim, body: reply.body };
      return final;
    }
    if (reply.status === 401) {
      clearSession();
      if (retries === 0) {
        retries = 1;
        startChallenge();
        return final ?? { state: "pending", stage };
      }
      return fail(7);
    }
    return fail(6);
  }
  function cancel(): RewardResult {
    if (final !== undefined) {
      return final;
    }
    const pending = id;
    id = 0;
    sign = undefined;
    final = { state: "cancelled", scope, code: 6 };
    if (pending) {
      transport.cancel(pending);
    }
    return final;
  }
  if (!origin || origin.length >= 512) {
    fail(1);
  } else if (!isHex(identity.accountId, 64)) {
    fail(2);
  } else if (
    options.session.origin !== origin ||
    options.session.accountId !== identity.accountId ||
    options.session.clientId !== identity.clientId
  ) {
    fail(2);
  } else if (
    body === undefined ||
    !plainText(identity.clientId) ||
    !integer(timeout, 1, 120000) ||
    !integer(maxBytes, 1, 5242880)
  ) {
    fail(3);
  } else if (tokenValid(options.session.value, now)) {
    startBearer();
  } else {
    startChallenge();
  }
  return { poll, cancel };
}
