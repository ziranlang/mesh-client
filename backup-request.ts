import { native } from "ziran/host";
import type { ClientId } from "./client-id";
import type { AccountKeys, KeyProvider } from "./keys";
import type { BoundSession, Transport } from "./login";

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

export const startBackupRequest: (
  auth: BackupRequestAuth,
  request: BackupRequest,
  transport: Transport
) => BackupRequestOperation = native("mesh.startBackupRequest");
