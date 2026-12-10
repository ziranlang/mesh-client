import { native } from "ziran/host";
import type { Options, Result } from "../argon2id/derive";
import type { Recovery } from "./recovery";
import type { KeyProvider } from "./keys";
import type { RecoveryKeys } from "./backup";

// Providers copy inputs before returning. Importing this contract binds no service.
export interface Derivation {
  start: (password: number[], salt: number[], options: Options) => Result;
  poll: (id: number) => Result;
  cancel: (id: number) => Result;
}

export type BackupResult =
  | { state: "pending" }
  | { state: "sealed"; text: string; verifier?: string }
  | { state: "opened"; recovery: Recovery }
  | { state: "cancelled" }
  | { state: "error"; error: string };

export interface BackupOperation {
  poll: () => BackupResult;
  cancel: () => BackupResult;
}

export const failedBackup: (error: string) => BackupOperation =
  native("mesh.failedBackup");
export const deriveBackup: (
  password: string,
  salt: string,
  provider: Derivation,
  finish: (keys: RecoveryKeys) => BackupResult
) => BackupOperation = native("mesh.deriveBackup");
export const startSealBackup: (
  recovery: Recovery,
  password: string,
  provider: Derivation,
  random: () => string,
  online?: boolean
) => BackupOperation = native("mesh.startSealBackup");
export const startOpenBackup: (
  text: string,
  password: string,
  provider: Derivation,
  keys: KeyProvider
) => BackupOperation = native("mesh.startOpenBackup");
