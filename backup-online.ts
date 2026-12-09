import { parseJson } from "ziran";
import type { Header, Result } from "../http/text";
import { isHex } from "../bytes/hex";
import { isObject } from "../json/json";
import { openBackup, parseBackup } from "./backup";
import { deriveBackup } from "./backup-operation";
import type { BackupOperation, BackupResult, Derivation } from "./backup-operation";
import type { ClientId } from "./client-id";
import { accountSigner } from "./keys";
import type { AccountKeys, KeyProvider } from "./keys";
import { startLogin } from "./login";
import type { LoginResult, Transport } from "./login";
import { nodeOrigin } from "./origin";
import { validPasswordText } from "./passphrase";
import { sessionValid } from "./session";

function accountReference(input: string): string {
  let start = 0,
    end = input.length;
  while (start < end && input.charCodeAt(start) <= 32) {
    start++;
  }
  while (start < end && input.charCodeAt(end - 1) <= 32) {
    end--;
  }
  const text = input.slice(start, end);
  const offset = text.charAt(0) === "@" ? 1 : 0;
  const length = text.length - offset;
  if (length !== 64 && (length < 4 || length > 32)) {
    return "";
  }
  let account = "";
  for (let i = offset; i < text.length; i++) {
    const code = text.charCodeAt(i);
    const lower = code >= 65 && code <= 90 ? code + 32 : code;
    if (
      lower !== 95 &&
      !(lower >= 97 && lower <= 122) &&
      !(lower >= 48 && lower <= 57)
    ) {
      return "";
    }
    account += String.fromCharCode(lower);
  }
  return length === 64 && !isHex(account, 64) ? "" : account;
}

function lowerHex(value: unknown, length: number): value is string {
  if (typeof value !== "string" || value.length !== length) {
    return false;
  }
  for (let i = 0; i < length; i++) {
    const c = value.charCodeAt(i);
    if (!(c >= 48 && c <= 57) && !(c >= 97 && c <= 102)) {
      return false;
    }
  }
  return true;
}

function response(body: string): Record<string, unknown> | undefined {
  const parsed = parseJson(body);
  return parsed.ok && isObject(parsed.value) ? parsed.value : undefined;
}

function post(
  transport: Transport,
  url: string,
  body: string,
  maxBytes: number,
  token: string
): Result {
  const headers: Header[] = [
    { name: "Accept", value: "application/json" },
    { name: "Content-Type", value: "application/json" }
  ];
  if (token) {
    headers.push({ name: "Authorization", value: "Bearer " + token });
  }
  return transport.start({
    url,
    method: "POST",
    headers,
    body,
    timeout: 10000,
    maxBytes
  });
}

interface OpenOptions {
  origin: string;
  account: string;
  password: string;
  derivation: Derivation;
  keys: KeyProvider;
}

export function startOnlineBackupOpen(
  options: OpenOptions,
  transport: Transport
): BackupOperation {
  const origin = nodeOrigin(options.origin),
    account = accountReference(options.account),
    provider = options.derivation,
    keys = options.keys;
  let password = options.password,
    salt = "",
    seal: number[] = [],
    id = 0;
  let derivation: BackupOperation | undefined, final: BackupResult | undefined;

  function finish(result: BackupResult): BackupResult {
    password = "";
    if (derivation !== undefined) {
      derivation.cancel();
      derivation = undefined;
    }
    for (let i = 0; i < seal.length; i++) {
      seal[i] = 0;
    }
    seal = [];
    final = result;
    return result;
  }

  function send(path: string, body: string, maxBytes: number): BackupResult {
    const request = post(
      transport,
      origin + "/api/v1/account-backup/" + path,
      body,
      maxBytes,
      ""
    );
    if (request.state !== "started") {
      return { state: "error", error: "node" };
    }
    id = request.id;
    return { state: "pending" };
  }

  if (!origin || !account) {
    finish({ state: "error", error: origin ? "account-reference" : "node" });
  } else if (!validPasswordText(password)) {
    finish({ state: "error", error: "password-text" });
  } else {
    const started = send("salt", JSON.stringify({ account }), 1024);
    if (started.state === "error") {
      finish(started);
    }
  }

  function poll(): BackupResult {
    if (final !== undefined) {
      return final;
    }
    if (derivation !== undefined) {
      const next = derivation.poll();
      if (id || next.state !== "pending") {
        derivation = undefined;
      }
      return next.state === "error" || next.state === "cancelled" ? finish(next) : next;
    }
    const reply = transport.poll(id);
    if (reply.state === "pending") {
      return { state: "pending" };
    }
    if (reply.state === "started") {
      transport.cancel(id);
    }
    id = 0;
    if (reply.state !== "done" || reply.status !== 200) {
      const error =
        reply.state === "done" && reply.status === 403 && salt
          ? "credentials"
          : reply.state === "done" && reply.status === 429
            ? "rate-limit"
            : "node";
      return finish({ state: "error", error });
    }
    const value = response(reply.body);
    if (!salt) {
      if (value === undefined || !lowerHex(value.salt, 32)) {
        return finish({ state: "error", error: "protocol" });
      }
      salt = value.salt;
      derivation = deriveBackup(password, salt, provider, (derived) => {
        for (let i = 0; i < derived.seal.length; i++) {
          seal.push(derived.seal[i]);
        }
        return send("open", JSON.stringify({ account, proof: derived.proof }), 18432);
      });
      password = "";
      return { state: "pending" };
    }
    if (
      value === undefined ||
      !lowerHex(value.account_id, 64) ||
      (account.length === 64 && account !== value.account_id) ||
      typeof value.backup !== "string"
    ) {
      return finish({ state: "error", error: "protocol" });
    }
    const backup = parseBackup(value.backup);
    if (backup === undefined || backup.salt !== salt) {
      return finish({ state: "error", error: "protocol" });
    }
    const opened = openBackup(backup, { seal, proof: "", verifier: "" }, keys);
    if (!opened.ok) {
      return finish({ state: "error", error: opened.error });
    }
    return finish(
      opened.recovery.keys.accountId === value.account_id
        ? { state: "opened", recovery: opened.recovery }
        : { state: "error", error: "protocol" }
    );
  }

  function cancel(): BackupResult {
    if (final !== undefined) {
      return final;
    }
    if (id) {
      transport.cancel(id);
      id = 0;
    }
    return finish({ state: "cancelled" });
  }
  return { poll, cancel };
}

export type OnlineSaveResult =
  { state: "pending" | "saved" | "cancelled" } | { state: "error"; error: string };

export interface OnlineSaveOperation {
  poll: () => OnlineSaveResult;
  cancel: () => OnlineSaveResult;
}

interface SaveOptions {
  origin: string;
  keys: AccountKeys;
  provider: KeyProvider;
  client: () => ClientId;
  now: () => number;
  current: () => boolean;
  text: string;
  verifier: string;
  twoFactor: string;
}

export function startOnlineBackupSave(
  options: SaveOptions,
  transport: Transport
): OnlineSaveOperation {
  const origin = nodeOrigin(options.origin),
    accountId = options.keys.accountId,
    publicKey = options.keys.publicKey,
    client = options.client,
    now = options.now,
    current = options.current,
    backup = parseBackup(options.text);
  let text = options.text,
    verifier = options.verifier,
    twoFactor = options.twoFactor;
  let sign = accountSigner(options.keys, options.provider),
    login: { poll: () => LoginResult; cancel: () => LoginResult } | undefined,
    final: OnlineSaveResult | undefined,
    id = 0;

  function finish(result: OnlineSaveResult): OnlineSaveResult {
    sign = () => undefined;
    text = "";
    verifier = "";
    twoFactor = "";
    login = undefined;
    final = result;
    return result;
  }

  if (!origin || backup === undefined || !lowerHex(verifier, 64)) {
    finish({ state: "error", error: origin ? "format" : "node" });
  }

  function poll(): OnlineSaveResult {
    if (final !== undefined) {
      return final;
    }
    if (id) {
      const reply = transport.poll(id);
      if (reply.state === "pending") {
        return { state: "pending" };
      }
      if (reply.state === "started") {
        transport.cancel(id);
      }
      id = 0;
      const value =
        reply.state === "done" && reply.status === 200
          ? response(reply.body)
          : undefined;
      return finish(
        value !== undefined && value.stored === true
          ? { state: "saved" }
          : { state: "error", error: "node" }
      );
    }
    if (login === undefined) {
      const identity = client();
      if (identity.state === "error") {
        return finish(identity);
      }
      if (identity.state === "ready") {
        if (!current()) {
          return finish({ state: "error", error: "changed" });
        }
        login = startLogin(
          {
            origin,
            identity: { accountId, publicKey, clientId: identity.id, restore: false },
            sign,
            now,
            twoFactor
          },
          transport
        );
        sign = () => undefined;
        twoFactor = "";
      }
      return { state: "pending" };
    }
    const authenticated = login.poll();
    if (authenticated.state === "pending") {
      return { state: "pending" };
    }
    login = undefined;
    if (
      authenticated.state !== "ready" ||
      backup === undefined ||
      !sessionValid(authenticated.session.value, now())
    ) {
      return finish({
        state: "error",
        error:
          authenticated.state === "error" && authenticated.code === 8
            ? "two-factor"
            : "node"
      });
    }
    if (!current()) {
      return finish({ state: "error", error: "changed" });
    }
    const request = post(
      transport,
      origin + "/api/v1/account/backup",
      JSON.stringify({ backup: text, salt: backup.salt, verifier }),
      1024,
      authenticated.session.value.token
    );
    text = "";
    verifier = "";
    if (request.state !== "started") {
      return finish({ state: "error", error: "node" });
    }
    id = request.id;
    return { state: "pending" };
  }

  function cancel(): OnlineSaveResult {
    if (final !== undefined) {
      return final;
    }
    if (login !== undefined) {
      login.cancel();
    }
    if (id) {
      transport.cancel(id);
      id = 0;
    }
    return finish({ state: "cancelled" });
  }
  return { poll, cancel };
}
