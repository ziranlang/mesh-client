import { randomId } from "ziran";
import { decodeHex, isHex } from "../bytes/hex";
import {
  generate as generateDevice,
  publicKey as devicePublicKey,
  sign as signDevice
} from "../ed25519/keys";
import { generate, publicKey, sign as signAccount, verify } from "../mldsa44/keys";
import { accountSigner } from "./keys";
import type { AccountKeys } from "./keys";
import { createDevice, readDeviceSeed } from "./device";
import type { DeviceIdentity } from "./device";
import { login } from "./http";
import type { BoundSession, LoginResult } from "./login";
import { records } from "./records-http";
import type { RecordOperation, RegistrationHint } from "./records";
import { sessionValid } from "./session";
import type { DocumentStorage, DocumentWrite } from "../storage/documents";
import type { AccountSyncStore, Exchange } from "./inbe-store";
import { recordKey } from "./inbe-record";
import { openPage, sealRequest } from "./inbe-wire";
import type { SyncPolicy } from "./inbe-wire";
import { now } from "../time/time";

const application = "inbe";
const deviceKeys = {
  generate: generateDevice,
  publicKey: devicePublicKey,
  sign: signDevice
};
const accountKeys = { generate, publicKey, sign: signAccount, verify };

interface LoginOperation {
  poll: () => LoginResult;
  cancel: () => LoginResult;
}

export interface AccountSync {
  frame: () => void;
  request: () => void;
  stop: () => void;
  session: () => BoundSession | undefined;
}

function nonce(): number[] | undefined {
  const entropy = randomId();
  return isHex(entropy, 32) ? decodeHex(entropy.slice(0, 24)) : undefined;
}

function clear(bytes: number[]) {
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = 0;
  }
}

function encryptionKey(keys: AccountKeys): number[] | undefined {
  const secret = decodeHex(keys.privateKey);
  if (secret === undefined) {
    return undefined;
  }
  const key = recordKey(secret);
  clear(secret);
  return key;
}

export function accountSync(
  origin: string,
  keys: AccountKeys,
  storage: DocumentStorage,
  store: AccountSyncStore,
  current: () => boolean,
  change: (failed: boolean, refreshed: boolean) => void,
  policy: SyncPolicy
): AccountSync {
  let client: string | undefined, device: DeviceIdentity | undefined;
  let key = encryptionKey(keys),
    sign = accountSigner(keys, accountKeys);
  const accountId = keys.accountId,
    publicKey = keys.publicKey;
  let authenticating: LoginOperation | undefined;
  let session: BoundSession | undefined, registered: RegistrationHint | undefined;
  let exchange: Exchange | undefined, operation: RecordOperation | undefined;
  let cursor = "",
    stopped = false,
    nextRun = 0,
    uploading = false,
    requested = false,
    finishing = false;

  // Every app may start here concurrently. Install each identity document
  // only if absent, and reopen whichever value wins the durable write.
  const identityWrites: Record<string, DocumentWrite | undefined> = {};

  function identityWaiting(): boolean {
    return (
      identityWrites["client.id"] !== undefined ||
      identityWrites["device.key"] !== undefined
    );
  }

  function clientIdentity(): string | undefined {
    const held = identityWrites["client.id"];
    if (held !== undefined) {
      if (held.done() || held.conflict()) {
        identityWrites["client.id"] = undefined;
        const saved = storage.read("client.id");
        return saved.ok && !saved.missing && isHex(saved.text, 32)
          ? saved.text
          : undefined;
      }
      if (held.failed()) {
        identityWrites["client.id"] = undefined;
      }
      return undefined;
    }
    const result = storage.read("client.id");
    if (!result.ok) {
      return undefined;
    }
    if (!result.missing) {
      return isHex(result.text, 32) ? result.text : undefined;
    }
    const client = randomId();
    if (!isHex(client, 32)) {
      return undefined;
    }
    const write = storage.writeIf("client.id", client, { missing: true });
    if (write === undefined) {
      return undefined;
    }
    if (write.done()) {
      return client;
    }
    if (write.failed()) {
      return undefined;
    }
    identityWrites["client.id"] = write;
    return undefined;
  }

  function deviceIdentity(): DeviceIdentity | undefined {
    const held = identityWrites["device.key"];
    if (held !== undefined) {
      if (held.done() || held.conflict()) {
        identityWrites["device.key"] = undefined;
        const saved = storage.read("device.key");
        if (!saved.ok || saved.missing) {
          return undefined;
        }
        const restored = readDeviceSeed(saved.text, deviceKeys);
        return restored.ok ? restored.identity : undefined;
      }
      if (held.failed()) {
        identityWrites["device.key"] = undefined;
      }
      return undefined;
    }
    const result = storage.read("device.key");
    if (!result.ok) {
      return undefined;
    }
    const opened = result.missing
      ? createDevice(deviceKeys)
      : readDeviceSeed(result.text, deviceKeys);
    if (!opened.ok) {
      return undefined;
    }
    if (result.missing) {
      const seed = opened.identity.exportSeed();
      if (seed === undefined) {
        opened.identity.release();
        return undefined;
      }
      const write = storage.writeIf("device.key", seed, { missing: true });
      if (write === undefined) {
        opened.identity.release();
        return undefined;
      }
      if (write.done()) {
        return opened.identity;
      }
      if (write.failed()) {
        opened.identity.release();
        return undefined;
      }
      identityWrites["device.key"] = write;
      opened.identity.release();
      return undefined;
    }
    return opened.identity;
  }

  function cancel() {
    if (authenticating !== undefined) {
      authenticating.cancel();
    }
    if (operation !== undefined) {
      operation.cancel();
    }
    authenticating = undefined;
    operation = undefined;
    exchange = undefined;
    finishing = false;
  }

  function stop() {
    cancel();
    stopped = true;
    if (device !== undefined) {
      device.release();
    }
    session = undefined;
    registered = undefined;
    if (key !== undefined) {
      clear(key);
    }
    key = undefined;
    sign = () => undefined;
  }

  function retry(at: number) {
    cancel();
    uploading = false;
    nextRun = at + 5000;
    change(true, false);
  }

  function sendPage(at: number) {
    if (
      exchange === undefined ||
      client === undefined ||
      session === undefined ||
      device === undefined ||
      key === undefined
    ) {
      retry(at);
      return;
    }
    const request = exchange.request();
    const body = sealRequest(request, accountId, client, key, nonce, policy);
    if (body === undefined) {
      retry(at);
      return;
    }
    cursor = request.cursor;
    operation = records({
      origin,
      account: { accountId, clientId: client },
      appId: application,
      session,
      device: device.device,
      sign,
      now,
      random: () => randomId() + randomId(),
      body,
      registered
    });
  }

  function start(at: number) {
    if (client === undefined) {
      client = clientIdentity();
    }
    if (device === undefined) {
      device = deviceIdentity();
    }
    if (client === undefined || device === undefined || key === undefined) {
      if (identityWaiting()) {
        // An identity write is in flight; wait without failing the schedule.
        nextRun = at;
      } else {
        retry(at);
      }
      return;
    }
    if (session === undefined || !sessionValid(session.value, now())) {
      session = undefined;
      registered = undefined;
      authenticating = login({
        origin,
        identity: { accountId, publicKey, clientId: client, restore: false },
        sign,
        now
      });
      return;
    }
    const pending = store.startSync(uploading);
    exchange = pending.exchange;
    requested = false;
    sendPage(at);
  }

  function pollPage(at: number) {
    if (operation === undefined || exchange === undefined || key === undefined) {
      retry(at);
      return;
    }
    const reply = operation.poll();
    if (reply.state === "pending") {
      return;
    }
    if (reply.state !== "ready" || reply.status !== 200) {
      if (reply.state === "error" && reply.code === 7) {
        session = undefined;
        registered = undefined;
      }
      retry(at);
      return;
    }
    registered = reply.registration ?? undefined;
    const page = openPage(reply.body, key, policy);
    if (page === undefined || exchange.stage(cursor, page) !== "ok") {
      retry(at);
      return;
    }
    if (page.cursor !== "") {
      sendPage(at);
      return;
    }
    finishing = true;
    finishExchange(at);
  }

  // Polls the exchange's final durable document write. "pending" keeps the
  // exchange alive; the next frame resumes here instead of restaging pages.
  function finishExchange(at: number) {
    if (exchange === undefined) {
      retry(at);
      return;
    }
    const outcome = exchange.finish();
    if (outcome === "pending") {
      return;
    }
    finishing = false;
    if (outcome !== "ok") {
      retry(at);
      return;
    }
    cancel();
    const pending = store.uploads(1);
    if (pending.status !== "ok") {
      retry(at);
      return;
    }
    uploading = pending.writes.length !== 0;
    nextRun = uploading || requested ? at : at + 15000;
    change(false, true);
  }

  function frame() {
    if (stopped) {
      return;
    }
    if (!current()) {
      stop();
      return;
    }
    const at = Date.now();
    if (authenticating !== undefined) {
      const reply = authenticating.poll();
      if (reply.state === "ready") {
        session = reply.session;
        authenticating = undefined;
        start(at);
      } else if (reply.state !== "pending") {
        retry(at);
      }
    } else if (finishing) {
      finishExchange(at);
    } else if (operation !== undefined) {
      pollPage(at);
    } else if (at >= nextRun) {
      start(at);
    }
  }

  function request() {
    requested = true;
    if (authenticating === undefined && operation === undefined) {
      nextRun = 0;
    }
  }

  function activeSession(): BoundSession | undefined {
    return !stopped &&
      current() &&
      session !== undefined &&
      sessionValid(session.value, now())
      ? session
      : undefined;
  }

  return { frame, request, stop, session: activeSession };
}
