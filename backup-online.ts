import { native } from "ziran/host";
import type { BackupOperation, Derivation } from "./backup-operation";
import { startBackupRequest } from "./backup-request";
import type { BackupRequestAuth, BackupRequestOperation } from "./backup-request";
import type { KeyProvider } from "./keys";
import type { Transport } from "./login";

export type { BackupRequestOperation, BackupRequestResult } from "./backup-request";

interface OpenOptions {
  origin: string;
  account: string;
  password: string;
  derivation: Derivation;
  keys: KeyProvider;
}

export const startOnlineBackupOpen: (
  options: OpenOptions,
  transport: Transport
) => BackupOperation = native("mesh.startOnlineBackupOpen");

export type OnlineSaveResult =
  { state: "pending" | "saved" | "cancelled" } | { state: "error"; error: string };

export interface OnlineSaveOperation {
  poll: () => OnlineSaveResult;
  cancel: () => OnlineSaveResult;
}

interface SaveOptions extends BackupRequestAuth {
  text: string;
  verifier: string;
}

export const startOnlineBackupSave: (
  options: SaveOptions,
  transport: Transport
) => OnlineSaveOperation = native("mesh.startOnlineBackupSave");

export function startOnlineBackupStatus(
  options: BackupRequestAuth,
  transport: Transport
): BackupRequestOperation {
  return startBackupRequest(options, { method: "GET" }, transport);
}

export function startOnlineBackupRemoval(
  options: BackupRequestAuth,
  transport: Transport
): BackupRequestOperation {
  return startBackupRequest(options, { method: "DELETE" }, transport);
}
