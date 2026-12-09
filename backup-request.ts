import { parseJson } from "ziran";
import { isObject } from "../json/json";
import type { Header } from "../http/text";
import type { ClientId } from "./client-id";
import { accountSigner } from "./keys";
import type { AccountKeys, KeyProvider } from "./keys";
import { startLogin } from "./login";
import type { BoundSession, LoginResult, Transport } from "./login";
import { nodeOrigin } from "./origin";
import { sessionValid } from "./session";

export interface BackupRequestAuth {
  origin: string;
  keys: AccountKeys;
  provider: KeyProvider;
  client: () => ClientId;
  now: () => number;
  current: () => boolean;
  twoFactor: string;
  session?: { value?: BoundSession };
}

type BackupRequest = { method: "GET" | "DELETE" } | { method: "POST"; body: string };

export type BackupRequestResult =
  | { state: "ready"; stored: boolean; updatedAt?: number }
  | { state: "pending" | "cancelled" }
  | { state: "error"; error: string };

export interface BackupRequestOperation {
  poll: () => BackupRequestResult;
  cancel: () => BackupRequestResult;
}

function readResult(
  method: BackupRequest["method"],
  body: string
): BackupRequestResult {
  const decoded = parseJson(body);
  if (!decoded.ok || !isObject(decoded.value)) {
    return { state: "error", error: "protocol" };
  }
  const value = decoded.value;
  if (method === "DELETE" && typeof value.deleted === "boolean") {
    return { state: "ready", stored: false };
  }
  if (method === "POST" && value.stored === true) {
    return { state: "ready", stored: true };
  }
  if (method === "GET" && typeof value.stored === "boolean") {
    const seconds = value.updated_at;
    if (seconds === undefined) {
      return { state: "ready", stored: value.stored };
    }
    if (
      typeof seconds === "number" &&
      seconds >= 0 &&
      seconds <= 9007199254740991 &&
      Math.floor(seconds) === seconds
    ) {
      return { state: "ready", stored: value.stored, updatedAt: seconds };
    }
  }
  return { state: "error", error: "protocol" };
}

export function startBackupRequest(
  auth: BackupRequestAuth,
  request: BackupRequest,
  transport: Transport
): BackupRequestOperation {
  const origin = nodeOrigin(auth.origin),
    accountId = auth.keys.accountId,
    publicKey = auth.keys.publicKey,
    current = auth.current,
    now = auth.now,
    client = auth.client,
    cache = auth.session;
  const method: "GET" | "POST" | "DELETE" = request.method;
  let body = request.method === "POST" ? request.body : "",
    twoFactor = auth.twoFactor,
    sign = accountSigner(auth.keys, auth.provider),
    id = 0;
  let login: { poll: () => LoginResult; cancel: () => LoginResult } | undefined,
    used: BoundSession | undefined,
    final: BackupRequestResult | undefined;

  function finish(result: BackupRequestResult): BackupRequestResult {
    if (id) {
      transport.cancel(id);
      id = 0;
    }
    if (login !== undefined) {
      login.cancel();
      login = undefined;
    }
    body = "";
    twoFactor = "";
    sign = () => undefined;
    used = undefined;
    final = result;
    return result;
  }

  function send(session: BoundSession): BackupRequestResult {
    if (!sessionValid(session.value, now())) {
      return finish({ state: "error", error: "node" });
    }
    if (!current()) {
      return finish({ state: "error", error: "changed" });
    }
    const headers: Header[] = [
      { name: "Accept", value: "application/json" },
      { name: "Authorization", value: "Bearer " + session.value.token }
    ];
    if (method === "POST") {
      headers.push({ name: "Content-Type", value: "application/json" });
    }
    const reply = transport.start({
      url: origin + "/api/v1/account/backup",
      method: method === "POST" ? "POST" : method === "DELETE" ? "DELETE" : "GET",
      headers,
      body,
      timeout: 10000,
      maxBytes: 1024
    });
    body = "";
    if (
      reply.state !== "started" ||
      reply.id < 1 ||
      reply.id > 2147483647 ||
      Math.floor(reply.id) !== reply.id
    ) {
      return finish({ state: "error", error: "node" });
    }
    used = session;
    id = reply.id;
    return { state: "pending" };
  }

  function poll(): BackupRequestResult {
    if (final !== undefined) {
      return final;
    }
    if (!origin || !current()) {
      return finish({ state: "error", error: origin ? "changed" : "node" });
    }
    if (id) {
      const reply = transport.poll(id);
      if (reply.state === "pending") {
        return { state: "pending" };
      }
      if (reply.state !== "started") {
        id = 0;
      }
      if (!current()) {
        return finish({ state: "error", error: "changed" });
      }
      if (reply.state !== "done") {
        return finish({ state: "error", error: "node" });
      }
      if (reply.status === 200) {
        return finish(readResult(method, reply.body));
      }
      if (reply.status === 401 && cache !== undefined && cache.value === used) {
        cache.value = undefined;
      }
      return finish({
        state: "error",
        error: reply.status === 429 ? "rate-limit" : "node"
      });
    }
    if (login === undefined) {
      const identity = client();
      if (identity.state === "error") {
        return finish(identity);
      }
      if (identity.state !== "ready") {
        return { state: "pending" };
      }
      if (!current()) {
        return finish({ state: "error", error: "changed" });
      }
      const saved = cache === undefined ? undefined : cache.value;
      if (
        saved !== undefined &&
        saved.origin === origin &&
        saved.accountId === accountId &&
        saved.clientId === identity.id &&
        sessionValid(saved.value, now())
      ) {
        return send(saved);
      }
      if (cache !== undefined) {
        cache.value = undefined;
      }
      login = startLogin(
        {
          origin,
          identity: { accountId, publicKey, clientId: identity.id, restore: false },
          sign,
          now,
          twoFactor,
          // The released login accepts this signed field without an extra CORS header.
          twoFactorInBody: true
        },
        transport
      );
      sign = () => undefined;
      twoFactor = "";
      return { state: "pending" };
    }
    const authenticated = login.poll();
    if (authenticated.state === "pending") {
      return { state: "pending" };
    }
    login = undefined;
    if (authenticated.state !== "ready") {
      return finish({
        state: "error",
        error:
          authenticated.state === "error" ? (authenticated.twoFactor ?? "node") : "node"
      });
    }
    if (!current()) {
      return finish({ state: "error", error: "changed" });
    }
    const session = authenticated.session;
    if (cache !== undefined && sessionValid(session.value, now())) {
      cache.value = session;
    }
    return send(session);
  }

  function cancel(): BackupRequestResult {
    return final === undefined ? finish({ state: "cancelled" }) : final;
  }
  return { poll, cancel };
}
