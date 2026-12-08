// One original Mesh social request: account and friend operations over the
// bearer session from a completed login, advanced by explicit polls. The wire
// values mirror the mesh client used by Entity and Habits
// (git.waozi.xyz/ziranlang/mesh-client 490dd30: social.zi with the bearer
// request lifetime from client.zi and async_client.zi). Friend targets,
// stats queries and alias bodies reproduce the original normalization,
// percent-encoding and JSON quoting byte for byte.
import { byteLength, encodeUtf8 } from "../text/utf8";
import { isHex } from "../bytes/hex";
import type { Header, Request } from "../http/text";
import { challengePath, prepareLogin } from "./auth";
import type { AuthCode, Identity, Signer } from "./auth";
import { acceptLogin } from "./session";
import type { Session } from "./session";
import type { BoundSession, Transport } from "./login";
import { nodeOrigin } from "./origin";

// Existing Mesh result numbers are part of the client contract.
export type SocialCode = AuthCode;

export interface SocialScope {
  readonly origin: string;
  readonly accountId: string;
  readonly clientId: string;
}

export interface SocialOptions {
  origin: string;
  appId: string;
  identity: Identity;
  session: BoundSession;
  sign: Signer;
  now: () => number;
  timeout?: number;
  maxBytes?: number;
}

export type SocialRequest =
  | { kind: "send-friend-request"; target: string }
  | { kind: "friend-action"; requestId: string; action: string }
  | { kind: "remove-friend"; friendId: string }
  | { kind: "friend-requests" }
  | { kind: "friends" }
  | { kind: "friend-stats"; practice: string; metric: string }
  | { kind: "register-alias"; alias: string };
export type SocialStage = "challenge" | "login" | "bearer";
export type SocialResult =
  | { state: "pending"; stage: SocialStage }
  | { state: "ready"; scope: SocialScope; status: number; body: string }
  | { state: "cancelled"; scope: SocialScope; code: 6 }
  | { state: "error"; scope: SocialScope; code: SocialCode; transport: string };

export interface SocialOperation {
  poll: () => SocialResult;
  cancel: () => SocialResult;
}

const jsonAccept = "application/json",
  defaultTimeout = 15000,
  defaultReplyMax = 4095;
const friendsPath = "/api/v1/friends",
  friendRequestsPath = "/api/v1/friends/requests";
const aliasPath = "/api/v1/account/alias",
  loginPath = "/api/v1/sync/login";
const challengeReplyMax = 4095,
  loginReplyMax = 8191,
  statsPathMax = 768;

function digitUpper(digit: number): string {
  return String.fromCharCode(digit < 10 ? 48 + digit : 55 + digit);
}

function spaceByte(code: number): boolean {
  return code === 32 || code === 9 || code === 10 || code === 13;
}

function lowerByte(code: number): number {
  return code >= 65 && code <= 90 ? code + 32 : code;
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

// Spaces are trimmed, one leading '@' is optional, and the target is either a
// 64-hex account id (the '@' is dropped) or a 1..32 byte alias of lower-case
// letters, digits and '_', exactly like the original normalization.
export function normalizeFriendTarget(target: string): string | undefined {
  let at = 0;
  while (at < target.length && spaceByte(target.charCodeAt(at))) {
    at++;
  }
  if (at < target.length && target.charAt(at) === "@") {
    at++;
  }
  if (target.length - at >= 64) {
    let valid = true,
      id = "";
    for (let i = 0; i < 64; i++) {
      const lowered = lowerByte(target.charCodeAt(at + i));
      if (!((lowered >= 48 && lowered <= 57) || (lowered >= 97 && lowered <= 102))) {
        valid = false;
        break;
      }
      id += String.fromCharCode(lowered);
    }
    for (let end = at + 64; valid && end < target.length; end++) {
      if (!spaceByte(target.charCodeAt(end))) {
        valid = false;
      }
    }
    if (valid) {
      return id;
    }
  }
  let alias = "";
  while (at < target.length) {
    const lowered = lowerByte(target.charCodeAt(at));
    if (spaceByte(lowered)) {
      break;
    }
    if (
      !(
        (lowered >= 97 && lowered <= 122) ||
        (lowered >= 48 && lowered <= 57) ||
        lowered === 95
      ) ||
      alias.length >= 32
    ) {
      return undefined;
    }
    alias += String.fromCharCode(lowered);
    at++;
  }
  while (at < target.length) {
    if (!spaceByte(target.charCodeAt(at))) {
      return undefined;
    }
    at++;
  }
  if (alias.length < 1) {
    return undefined;
  }
  return "@" + alias;
}

export function buildFriendRequestBody(target: string): string | undefined {
  const normalized = normalizeFriendTarget(target);
  return normalized === undefined ? undefined : '{"target":' + quote(normalized) + "}";
}

// Reserved bytes are sent as upper-case %XX over the raw UTF-8; ':' stays
// ordinary, exactly like the original query writer.
function queryEncode(value: string): string {
  let out = "";
  const bytes = encodeUtf8(value);
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i];
    if (
      (byte >= 65 && byte <= 90) ||
      (byte >= 97 && byte <= 122) ||
      (byte >= 48 && byte <= 57) ||
      byte === 95 ||
      byte === 45 ||
      byte === 46 ||
      byte === 58
    ) {
      out += String.fromCharCode(byte);
    } else {
      out += "%" + digitUpper(byte >>> 4) + digitUpper(byte & 15);
    }
  }
  return out;
}

export function buildFriendStatsPath(
  appId: string,
  practice: string,
  metric: string
): string | undefined {
  if (!appId.length || !practice.length || !metric.length) {
    return undefined;
  }
  const path =
    "/api/v1/friends/stats?app=" +
    queryEncode(appId) +
    "&practice=" +
    queryEncode(practice) +
    "&metric=" +
    queryEncode(metric);
  return byteLength(path) < statsPathMax ? path : undefined;
}

function pathSegment(value: string): boolean {
  if (value.length < 1 || value.length > 128) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (!(
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122) ||
      (code >= 48 && code <= 57) ||
      code === 45 ||
      code === 95
    )) {
      return false;
    }
  }
  return true;
}

export function buildFriendActionPath(
  requestId: string,
  action: string
): string | undefined {
  if (!pathSegment(requestId) || (action !== "accept" && action !== "decline")) {
    return undefined;
  }
  return friendRequestsPath + "/" + requestId + "/" + action;
}

export function buildFriendPath(friendId: string): string | undefined {
  return isHex(friendId, 64) ? friendsPath + "/" + friendId : undefined;
}

export function buildAliasBody(accountId: string, alias: string): string | undefined {
  if (!isHex(accountId, 64) || byteLength(alias) < 1 || byteLength(alias) > 64) {
    return undefined;
  }
  return '{"user_id_hash":"' + accountId + '","alias":' + quote(alias) + "}";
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

export function startSocial(
  options: SocialOptions,
  request: SocialRequest,
  transport: Transport
): SocialOperation {
  const origin = nodeOrigin(options.origin);
  const identity: Identity = {
    accountId: options.identity.accountId,
    publicKey: options.identity.publicKey,
    clientId: options.identity.clientId,
    restore: options.identity.restore
  };
  const scope: SocialScope = {
    origin,
    accountId: identity.accountId,
    clientId: identity.clientId
  };
  const timeout = options.timeout ?? defaultTimeout,
    maxBytes = options.maxBytes ?? defaultReplyMax;
  const now = options.now();
  let sign: Signer | undefined = options.sign;
  let id = 0,
    stage: SocialStage = "challenge",
    retries = 0;
  let wire:
    { method: "GET" | "POST" | "DELETE"; path: string; body: string } | undefined;
  let final: SocialResult | undefined;
  function fail(code: SocialCode, reason = ""): SocialResult {
    sign = undefined;
    final = { state: "error", scope, code, transport: reason };
    return final;
  }
  function finish(result: SocialResult): SocialResult {
    sign = undefined;
    final = result;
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
    const request = wire;
    if (request === undefined) {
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
    if (request.body.length) {
      headers.push({ name: "Content-Type", value: jsonAccept });
    }
    send({
      url: origin + request.path,
      method: request.method,
      headers,
      body: request.body,
      timeout,
      maxBytes
    });
  }
  // Method, path and body are fixed at creation from one original social API.
  function buildWire():
    { method: "GET" | "POST" | "DELETE"; path: string; body: string } | undefined {
    if (request.kind === "send-friend-request") {
      const body = buildFriendRequestBody(request.target);
      return body === undefined
        ? undefined
        : { method: "POST", path: friendRequestsPath, body };
    }
    if (request.kind === "friend-action") {
      const path = buildFriendActionPath(request.requestId, request.action);
      return path === undefined ? undefined : { method: "POST", path, body: "{}" };
    }
    if (request.kind === "remove-friend") {
      const path = buildFriendPath(request.friendId);
      return path === undefined ? undefined : { method: "DELETE", path, body: "" };
    }
    if (request.kind === "friend-requests") {
      return { method: "GET", path: friendRequestsPath, body: "" };
    }
    if (request.kind === "friends") {
      return { method: "GET", path: friendsPath, body: "" };
    }
    if (request.kind === "friend-stats") {
      const path = buildFriendStatsPath(
        options.appId,
        request.practice,
        request.metric
      );
      return path === undefined ? undefined : { method: "GET", path, body: "" };
    }
    const body = buildAliasBody(identity.accountId, request.alias);
    return body === undefined ? undefined : { method: "POST", path: aliasPath, body };
  }
  function poll(): SocialResult {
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
      return finish({ state: "ready", scope, status: reply.status, body: reply.body });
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
  function cancel(): SocialResult {
    if (final !== undefined) {
      return final;
    }
    const pending = id;
    id = 0;
    const result = finish({ state: "cancelled", scope, code: 6 });
    if (pending) {
      transport.cancel(pending);
    }
    return result;
  }
  wire = buildWire();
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
    wire === undefined ||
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
