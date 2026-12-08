import { parseJson } from "ziran";
import { isHex } from "../bytes/hex";
import { sha256 } from "../crypto/sha256";
import type { Header, Request } from "../http/text";
import { isObject } from "../json/json";
import { byteLength } from "../text/utf8";
import { challengePath, twoFactorCode } from "./auth";
import type { Identity, Signer } from "./auth";
import type { BoundSession, Transport } from "./login";
import { nodeOrigin } from "./origin";
import { sessionValid } from "./session";

export interface AccountScope {
  readonly origin: string;
  readonly accountId: string;
  readonly clientId: string;
}

export interface AccountOptions extends AccountScope {
  session: BoundSession;
  now: () => number;
  timeout?: number;
  maxBytes?: number;
}

export interface DeletionOptions {
  origin: string;
  identity: Identity;
  sign: Signer;
  twoFactor?: string;
  timeout?: number;
}

export type AccountAction =
  | { kind: "two-factor-status" }
  | { kind: "two-factor-setup" }
  | { kind: "two-factor-confirm"; code: string; revokeOtherSessions?: boolean }
  | { kind: "two-factor-disable"; code: string; revokeOtherSessions?: boolean }
  | { kind: "two-factor-recovery"; code: string };

type AccountStage = "request" | "challenge" | "delete";
type AccountFailureCode = 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8;
export type AccountResult =
  | { state: "pending"; stage: AccountStage }
  | { state: "ready"; scope: AccountScope; code: 0; status: number; body: string }
  | { state: "cancelled"; scope: AccountScope; code: 6 }
  | {
      state: "error";
      scope: AccountScope;
      code: AccountFailureCode;
      transport: string;
      status: number;
      body: string;
    };

export interface AccountOperation {
  poll: () => AccountResult;
  cancel: () => AccountResult;
}

export type PreparedDeletion =
  { ok: true; body: string; headers: Header[] } | { ok: false; code: 3 | 4 | 5 };

const deletePath = "/api/v1/account/delete",
  twoFactorPath = "/api/v1/account/2fa";
const json = "application/json",
  defaultTimeout = 15000,
  defaultReplyMax = 4095;

// The original wire writer uses upper-case digits for control-byte escapes.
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

export function buildDeleteBody(
  accountId: string,
  publicKey: string
): string | undefined {
  if (!isHex(accountId, 64) || !publicKey.length || publicKey.length >= 4096) {
    return undefined;
  }
  const body =
    '{"user_id_hash":' + quote(accountId) + ',"public_key":' + quote(publicKey) + "}";
  return byteLength(body) < 4096 ? body : undefined;
}

export function buildTwoFactorActionBody(
  code: string,
  revokeOtherSessions: boolean
): string | undefined {
  if (code.length >= 256) {
    return undefined;
  }
  const suffix = revokeOtherSessions ? ',"revoke_other_sessions":true}' : "}";
  const body = '{"code":' + quote(code) + suffix;
  return byteLength(body) < 256 ? body : undefined;
}

export function prepareDelete(
  accountId: string,
  publicKey: string,
  challenge: string,
  sign: Signer,
  twoFactor = ""
): PreparedDeletion {
  if (byteLength(challenge) > defaultReplyMax) {
    return { ok: false, code: 4 };
  }
  const parsed = parseJson(challenge);
  if (
    !parsed.ok ||
    !isObject(parsed.value) ||
    typeof parsed.value.nonce !== "string" ||
    !isHex(parsed.value.nonce, 64)
  ) {
    return { ok: false, code: 4 };
  }
  const body = buildDeleteBody(accountId, publicKey);
  if (body === undefined || !twoFactorCode(twoFactor)) {
    return { ok: false, code: 3 };
  }
  const message =
    "mesh-sync-v1\nPOST\n" +
    deletePath +
    "\n" +
    sha256(body) +
    "\n" +
    parsed.value.nonce +
    "\n";
  const signature = sign(message);
  if (signature === undefined || !isHex(signature, 4840)) {
    return { ok: false, code: 5 };
  }
  const headers: Header[] = [
    { name: "Accept", value: json },
    { name: "Content-Type", value: json },
    { name: "X-Mesh-User", value: accountId },
    { name: "X-Mesh-Signature", value: signature }
  ];
  if (twoFactor.length) {
    headers.push({ name: "X-Mesh-2FA", value: twoFactor });
  }
  return { ok: true, body, headers };
}

function integer(value: number, min: number, max: number): boolean {
  return value >= min && value <= max && Math.floor(value) === value;
}

function validClientId(value: string): boolean {
  if (!value.length || value.length > 8192) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const unit = value.charCodeAt(i);
    if (unit !== 9 && (unit < 32 || unit > 126)) {
      return false;
    }
  }
  return true;
}

function error(
  scope: AccountScope,
  code: AccountFailureCode,
  transport = "",
  status = 0,
  body = ""
): AccountResult {
  return { state: "error", scope, code, transport, status, body };
}

function rejected(scope: AccountScope, code: AccountFailureCode): AccountOperation {
  const result = error(scope, code);
  return { poll: () => result, cancel: () => result };
}

type PrepareDeletionRequest = (challenge: string) => Request | 3 | 4 | 5;

function prepareDeletionRequest(
  scope: AccountScope,
  publicKey: string,
  sign: Signer,
  twoFactor: string,
  timeout: number
): PrepareDeletionRequest {
  return (challenge: string): Request | 3 | 4 | 5 => {
    const prepared = prepareDelete(
      scope.accountId,
      publicKey,
      challenge,
      sign,
      twoFactor
    );
    if (!prepared.ok) {
      return prepared.code;
    }
    return {
      url: scope.origin + deletePath,
      method: "POST",
      headers: prepared.headers,
      body: prepared.body,
      timeout,
      maxBytes: defaultReplyMax
    };
  };
}

function startOperation(
  scope: AccountScope,
  transport: Transport,
  request: Request,
  prepare?: PrepareDeletionRequest
): AccountOperation {
  let stage: AccountStage = prepare === undefined ? "request" : "challenge";
  let id = 0,
    maxBytes = 0;
  let final: AccountResult | undefined;

  function finish(result: AccountResult): AccountResult {
    prepare = undefined;
    final = result;
    return result;
  }
  function send(next: Request) {
    maxBytes = next.maxBytes;
    const reply = transport.start(next);
    if (reply.state === "started" && integer(reply.id, 1, 2147483647)) {
      if (final === undefined) {
        id = reply.id;
      } else {
        transport.cancel(reply.id);
      }
    } else if (final === undefined) {
      finish(
        error(
          scope,
          stage === "challenge" ? 4 : 6,
          reply.state === "error" ? reply.error : "protocol"
        )
      );
    }
  }
  function poll(): AccountResult {
    const settled = final;
    if (settled !== undefined) {
      return settled;
    }
    const reply = transport.poll(id);
    const afterPoll = final;
    if (afterPoll !== undefined) {
      return afterPoll;
    }
    if (reply.state === "pending") {
      return { state: "pending", stage };
    }
    id = 0;
    if (reply.state !== "done") {
      return finish(
        error(
          scope,
          stage === "challenge" ? 4 : 6,
          reply.state === "error" ? reply.error : "protocol"
        )
      );
    }
    if (!integer(reply.status, 200, 599)) {
      return finish(error(scope, stage === "challenge" ? 4 : 6, "protocol"));
    }
    if (byteLength(reply.body) > maxBytes) {
      return finish(error(scope, stage === "challenge" ? 4 : 6, "size", reply.status));
    }
    const status = reply.status;
    if (stage === "challenge") {
      if (status !== 200) {
        return finish(error(scope, status === 401 ? 7 : 4, "", status));
      }
      const next = prepare;
      prepare = undefined;
      if (next === undefined) {
        return finish(error(scope, 5));
      }
      const deletion = next(reply.body);
      const afterSign = final;
      if (afterSign !== undefined) {
        return afterSign;
      }
      if (typeof deletion === "number") {
        return finish(error(scope, deletion));
      }
      stage = "delete";
      send(deletion);
      return final ?? { state: "pending", stage };
    }
    if (status < 300) {
      return finish({
        state: "ready",
        scope,
        code: 0,
        status,
        body: stage === "request" ? reply.body : ""
      });
    }
    if (stage === "request") {
      return finish(error(scope, status === 401 ? 7 : 6, "", status, reply.body));
    }
    if (status === 401) {
      const decoded = parseJson(reply.body);
      const needsTwoFactor =
        decoded.ok && isObject(decoded.value) && decoded.value.error === "2fa_required";
      return finish(error(scope, needsTwoFactor ? 8 : 7, "", status));
    }
    return finish(error(scope, status === 403 ? 7 : 6, "", status));
  }
  function cancel(): AccountResult {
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

  send(request);
  return { poll, cancel };
}

export function startDeletion(
  options: DeletionOptions,
  transport: Transport
): AccountOperation {
  const { accountId, clientId, publicKey } = options.identity;
  const origin = nodeOrigin(options.origin),
    twoFactor = options.twoFactor ?? "",
    timeout = options.timeout ?? defaultTimeout;
  const scope: AccountScope = { origin, accountId, clientId };
  if (!origin || origin.length >= 512) {
    return rejected(scope, 1);
  }
  const path = challengePath(accountId);
  if (path === undefined) {
    return rejected(scope, 2);
  }
  if (!twoFactorCode(twoFactor) || !integer(timeout, 1, 120000)) {
    return rejected(scope, 3);
  }
  return startOperation(
    scope,
    transport,
    {
      url: origin + path,
      method: "GET",
      headers: [{ name: "Accept", value: json }],
      body: "",
      timeout,
      maxBytes: defaultReplyMax
    },
    prepareDeletionRequest(scope, publicKey, options.sign, twoFactor, timeout)
  );
}

export function startAccount(
  options: AccountOptions,
  action: AccountAction,
  transport: Transport
): AccountOperation {
  const { accountId, clientId, session } = options;
  const origin = nodeOrigin(options.origin),
    timeout = options.timeout ?? defaultTimeout,
    maxBytes = options.maxBytes ?? defaultReplyMax;
  const scope: AccountScope = { origin, accountId, clientId };
  if (!origin || origin.length >= 512) {
    return rejected(scope, 1);
  }
  if (
    !isHex(accountId, 64) ||
    session.origin !== origin ||
    session.accountId !== accountId ||
    session.clientId !== clientId
  ) {
    return rejected(scope, 2);
  }
  if (
    !validClientId(clientId) ||
    !integer(timeout, 1, 120000) ||
    !integer(maxBytes, 1, 5242880)
  ) {
    return rejected(scope, 3);
  }

  let path = twoFactorPath,
    method: "GET" | "POST" = "POST",
    body: string | undefined;
  if (action.kind === "two-factor-status") {
    method = "GET";
    body = "";
  } else if (action.kind === "two-factor-setup") {
    path += "/totp/setup";
    body = "{}";
  } else if (action.kind === "two-factor-confirm") {
    path += "/totp/confirm";
    body = buildTwoFactorActionBody(action.code, action.revokeOtherSessions ?? false);
  } else if (action.kind === "two-factor-disable") {
    path += "/disable";
    body = buildTwoFactorActionBody(action.code, action.revokeOtherSessions ?? false);
  } else if (action.kind === "two-factor-recovery") {
    path += "/recovery/regenerate";
    body = buildTwoFactorActionBody(action.code, false);
  }
  if (body === undefined) {
    return rejected(scope, 3);
  }
  const stored = session.value;
  const value = {
    token: stored.token,
    alias: stored.alias,
    aliasKnown: stored.aliasKnown,
    picture: stored.picture,
    pictureKnown: stored.pictureKnown,
    expiresIn: stored.expiresIn,
    serverTime: stored.serverTime,
    loginTime: stored.loginTime,
    expiresAt: stored.expiresAt
  };
  if (!sessionValid(value, options.now())) {
    return rejected(scope, 7);
  }
  const headers: Header[] = [
    { name: "X-Mesh-User", value: accountId },
    { name: "X-Mesh-Client", value: clientId },
    { name: "Authorization", value: "Bearer " + value.token },
    { name: "Accept", value: json }
  ];
  if (body.length) {
    headers.push({ name: "Content-Type", value: json });
  }
  return startOperation(scope, transport, {
    url: origin + path,
    method,
    headers,
    body,
    timeout,
    maxBytes
  });
}
