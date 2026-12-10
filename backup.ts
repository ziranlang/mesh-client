import { native } from "ziran/host";
import type { Recovery, Recovered } from "./recovery";
import type { KeyProvider } from "./keys";

export type { Recovery, Recovered } from "./recovery";

export interface RecoveryKeys {
  seal: number[];
  proof: string;
  verifier: string;
}

export interface Backup {
  salt: string;
  nonce: string;
  ciphertext: string;
  authenticated: string;
}

export const parseBackup: (input: string) => Backup | undefined =
  native("mesh.parseBackup");
export const recoveryKeys: (material: number[]) => RecoveryKeys | undefined =
  native("mesh.recoveryKeys");
export const sealBackup: (
  recovery: Recovery,
  derived: RecoveryKeys,
  salt: string,
  nonce: string
) => string | undefined = native("mesh.sealBackup");
export const openBackup: (
  backup: Backup,
  derived: RecoveryKeys,
  provider: KeyProvider
) => Recovered = native("mesh.openBackup");
