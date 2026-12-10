// One original Mesh record-request operation: a signed transaction over the
// bearer session from a completed login, advanced by explicit polls. The wire
// values mirror the mesh client used by Entity and Habits
// (git.waozi.xyz/ziranlang/mesh-client 490dd30: client.zi, async_client.zi,
// async_sync.zi, sync.zi, transaction.zi). That protocol has no per-record
// signatures: the bearer session authenticates the request, the account key
// signs the device registration and the sync transaction, and the registered
// device key co-signs the transaction. Payloads and paging stay app-owned.
import { native } from "ziran";
import type { AuthCode, Signer } from "./auth";
import type { BoundSession, Transport } from "./login";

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

const start: (
  options: RecordOptions,
  transport: Transport,
  scope: () => { origin: string; accountId: string; clientId: string }
) => RecordOperation = native("mesh.startRecords");

// One explicit operation. Polling advances it; the caller owns I/O and persistence.
export function startRecords(
  options: RecordOptions,
  transport: Transport
): RecordOperation {
  const operation = start(
    options,
    {
      start: (request) => transport.start(request),
      poll: (id) => transport.poll(id),
      cancel: (id) => transport.cancel(id)
    },
    () => {
      // The first clock callback can change the live scope before validation.
      const session = options.session;
      return {
        origin: session.origin,
        accountId: session.accountId,
        clientId: session.clientId
      };
    }
  );
  // Retain the caller's terminal object across WebAssembly boundary calls.
  let final: RecordResult | undefined;
  function read(action: () => RecordResult): RecordResult {
    if (final !== undefined) {
      return final;
    }
    const result = action();
    if (result.state !== "pending") {
      final = result;
    }
    return result;
  }
  return { poll: () => read(operation.poll), cancel: () => read(operation.cancel) };
}
