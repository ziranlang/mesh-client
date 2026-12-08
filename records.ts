// One original Mesh record-request operation: a signed transaction over the
// bearer session from a completed login, advanced by explicit polls. The wire
// values mirror the mesh client used by Entity and Habits
// (git.waozi.xyz/ziranlang/mesh-client 490dd30: client.zi, async_client.zi,
// async_sync.zi, sync.zi, transaction.zi). That protocol has no per-record
// signatures: the bearer session authenticates the request, the account key
// signs the device registration and the sync transaction, and the registered
// device key co-signs the transaction. Payloads and paging stay app-owned.
import { parseJson } from "ziran";
import { sha256 } from "../crypto/sha256";
import { isObject } from "../json/json";
import { byteLength } from "../text/utf8";
import { isHex } from "../bytes/hex";
import type { Header, Request, Result } from "../http/text";
import type { AuthCode, Signer } from "./auth";
import type { BoundSession, Transport } from "./login";
import { nodeOrigin } from "./origin";
import { sessionValid } from "./session";
import type { Session } from "./session";

// Existing Mesh result numbers are part of the client contract.
export type RecordCode = AuthCode;
export type DeviceSigner = (message: string) => string | undefined;

export interface Device {
  keyId: string;
  publicKey: string;
  sign: DeviceSigner;
}

export interface RecordAccount {
  accountId: string;
  clientId: string;
}
// Public registration hint the application persists beside its session; it
// never contains secrets.
export interface RegistrationHint {
  server: string;
  account: string;
  app: string;
  client: string;
  device: string;
  publicKey: string;
  expiresAt: number;
}

export interface RecordOptions {
  origin: string;
  account: RecordAccount;
  appId: string;
  session: BoundSession;
  device: Device;
  sign: Signer;
  now: () => number;
  random: () => string | undefined;
  body: string;
  registered?: RegistrationHint;
  // Caller reply capacity for the sync reply (the original output buffer);
  // whole bytes from 1 to syncReplyMax, defaulting to syncReplyMax.
  maxBytes?: number;
}

export type RecordResult =
  | { state: "pending"; stage: "registration" | "sync" }
  | {
      state: "ready";
      scope: { origin: string; accountId: string; appId: string };
      status: number;
      body: string;
      registration: RegistrationHint | null;
    }
  | { state: "cancelled" }
  | { state: "error"; code: RecordCode; transport: string };

export interface RecordOperation {
  poll: () => RecordResult;
  cancel: () => RecordResult;
}

const registrationPath = "/api/v1/account/devices",
  syncPath = "/api/v1/sync";
const registrationMessageMax = 1024,
  registrationBodyMax = 6144;
const transactionMessageMax = 4096,
  transactionHeaderMax = 8192,
  urlMax = 2047;
const registrationReplyMax = 2047,
  syncReplyMax = 5242880,
  requestTimeout = 30000;
const registrationWindow = 3600,
  transactionExpiry = 300,
  serverClockWindow = 86400;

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

function errorField(body: string): string | undefined {
  const decoded = parseJson(body);
  return decoded.ok &&
    isObject(decoded.value) &&
    typeof decoded.value.error === "string"
    ? decoded.value.error
    : undefined;
}

// One explicit operation. Polling advances it; no timer, retry, redirect,
// login, account selection or persistence is hidden in this module.
export function startRecords(
  options: RecordOptions,
  transport: Transport
): RecordOperation {
  const origin = nodeOrigin(options.origin),
    appId = options.appId,
    body = options.body;
  const random = options.random,
    clock = options.now;
  // The caller owns the sync reply capacity like the original output buffer;
  // it is validated as payload before any byte is sent.
  const replyMax = options.maxBytes === undefined ? syncReplyMax : options.maxBytes;
  // One immutable snapshot taken before any byte is sent: later mutations of
  // the caller's options cannot change what this operation sends, and signer
  // references are released on every terminal path.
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
  const given = options.registered;
  let hint: RegistrationHint | undefined | null;
  if (given === undefined) {
    hint = undefined;
  } else {
    hint = {
      server: given.server,
      account: given.account,
      app: given.app,
      client: given.client,
      device: given.device,
      publicKey: given.publicKey,
      expiresAt: given.expiresAt
    };
  }
  let accountSign: Signer | undefined = options.sign,
    deviceSign: DeviceSigner | undefined = options.device.sign;
  const now = clock();
  let stage: "registration" | "sync" = "registration",
    id = 0;
  let cached = false,
    registrationRetried = false,
    replays = 0;
  let final: RecordResult | undefined;
  function fail(code: RecordCode, reason = ""): RecordResult {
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
  // Every send re-reads the clock: a session that expired while an earlier
  // request was in flight never sends followup bytes. Server time comes from
  // the login exchange; a stale or missing pair uses the local clock, exactly
  // like the original client.
  function gate(): number | undefined {
    const at = clock();
    return sessionValid(session, at) ? at : undefined;
  }
  function serverNow(at: number): number {
    if (
      session.serverTime <= 0 ||
      session.loginTime <= 0 ||
      at < session.loginTime ||
      at - session.loginTime > serverClockWindow
    ) {
      return at;
    }
    return session.serverTime + at - session.loginTime;
  }
  function nonce(): string | undefined {
    const value = random();
    return value !== undefined && isHex(value, 64) ? value : undefined;
  }
  function accountSignature(message: string): string | undefined {
    const signature = accountSign !== undefined ? accountSign(message) : undefined;
    return signature !== undefined && isHex(signature, 4840) ? signature : undefined;
  }
  function deviceSignature(message: string): string | undefined {
    const signature = deviceSign !== undefined ? deviceSign(message) : undefined;
    return signature !== undefined && isHex(signature, 128) ? signature : undefined;
  }
  function registrationCurrent(at: number): boolean {
    if (
      hint === undefined ||
      hint === null ||
      at < 0 ||
      hint.expiresAt <= at ||
      hint.expiresAt - at > registrationWindow
    ) {
      return false;
    }
    return (
      hint.server === origin &&
      hint.account === account.accountId &&
      hint.app === appId &&
      hint.client === account.clientId &&
      hint.device === deviceKeyId &&
      hint.publicKey === devicePublicKey
    );
  }
  function remember(at: number): RegistrationHint | null {
    if (at < 0 || at > 9007199254740991 - registrationWindow) {
      return null;
    }
    return {
      server: origin,
      account: account.accountId,
      app: appId,
      client: account.clientId,
      device: deviceKeyId,
      publicKey: devicePublicKey,
      expiresAt: at + registrationWindow
    };
  }
  function sendRegistration() {
    const at = gate();
    if (at === undefined) {
      return fail(7);
    }
    const nonceValue = nonce();
    if (nonceValue === undefined) {
      return fail(5);
    }
    const effective = serverNow(at);
    if (effective <= 0 || effective > 9007199254740691) {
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
      nonceValue +
      "\n" +
      expiresAt +
      "\n";
    if (byteLength(message) >= registrationMessageMax) {
      return fail(3);
    }
    const signature = accountSignature(message);
    if (signature === undefined) {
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
      JSON.stringify(nonceValue) +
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
  function sendSync() {
    const at = gate();
    if (at === undefined) {
      return fail(7);
    }
    const txId = nonce();
    if (txId === undefined) {
      return fail(5);
    }
    const nonceValue = nonce();
    if (nonceValue === undefined) {
      return fail(5);
    }
    const bodyHash = sha256(body);
    const effective = serverNow(at);
    if (effective <= 0 || effective > 9007199254740691) {
      return fail(5);
    }
    const expiresAt = effective + transactionExpiry;
    const message =
      "mesh-tx-v1\n6\n" +
      txId +
      "\n" +
      account.accountId +
      "\n" +
      appId +
      "\n" +
      deviceKeyId +
      "\nPOST\n" +
      syncPath +
      "\n" +
      bodyHash +
      "\n" +
      nonceValue +
      "\n" +
      expiresAt +
      "\n";
    if (byteLength(message) >= transactionMessageMax) {
      return fail(3);
    }
    const signature = accountSignature(message);
    if (signature === undefined) {
      return fail(5);
    }
    const deviceSig = deviceSignature(message);
    if (deviceSig === undefined) {
      return fail(5);
    }
    const header =
      '{"protocol_version":6,"tx_id":' +
      JSON.stringify(txId) +
      ',"account_id":' +
      JSON.stringify(account.accountId) +
      ',"app_id":' +
      JSON.stringify(appId) +
      ',"device_key_id":' +
      JSON.stringify(deviceKeyId) +
      ',"method":"POST","path":' +
      JSON.stringify(syncPath) +
      ',"body_sha256":' +
      JSON.stringify(bodyHash) +
      ',"nonce":' +
      JSON.stringify(nonceValue) +
      ',"expires_at":' +
      expiresAt +
      ',"signature_context":"mesh-tx-v1","signature":' +
      JSON.stringify(signature) +
      ',"device_signature":' +
      JSON.stringify(deviceSig) +
      "}";
    if (byteLength(header) >= transactionHeaderMax) {
      return fail(3);
    }
    const target = url(syncPath);
    if (target === undefined) {
      return fail(1);
    }
    stage = "sync";
    send({
      url: target,
      method: "POST",
      headers: bearerHeaders({ name: "X-Mesh-Tx", value: header }),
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
    !plainText(account.clientId) ||
    !plainText(appId) ||
    !isHex(deviceKeyId, 64) ||
    !isHex(devicePublicKey, 64) ||
    !body.length ||
    Math.floor(replyMax) !== replyMax ||
    replyMax < 1 ||
    replyMax > syncReplyMax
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
  } else if (registrationCurrent(now)) {
    cached = true;
    sendSync();
  } else {
    sendRegistration();
  }
  function poll(): RecordResult {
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
      hint = remember(clock());
      sendSync();
      return final ?? { state: "pending", stage: "sync" };
    }
    if (reply.status >= 200 && reply.status < 300) {
      accountSign = undefined;
      deviceSign = undefined;
      final = {
        state: "ready",
        scope: { origin, accountId: account.accountId, appId },
        status: reply.status,
        body: reply.body,
        registration: remember(clock())
      };
      return final;
    }
    if (
      reply.status === 409 &&
      replays < 2 &&
      errorField(reply.body) === "signed transaction replay"
    ) {
      replays++;
      sendSync();
      return final ?? { state: "pending", stage: "sync" };
    }
    if (
      reply.status === 401 &&
      cached &&
      !registrationRetried &&
      errorField(reply.body) === "device key not registered"
    ) {
      registrationRetried = true;
      hint = undefined;
      sendRegistration();
      return final ?? { state: "pending", stage: "registration" };
    }
    return fail(reply.status === 401 ? 7 : 6);
  }
  function cancel(): RecordResult {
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
