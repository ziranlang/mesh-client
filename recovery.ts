import { native } from "ziran/host";
import type { AccountKeys, KeyProvider } from "./keys";

export interface Recovery {
  keys: AccountKeys;
  context: string;
}

export type Recovered = { ok: true; recovery: Recovery } | { ok: false; error: string };

export const writeRecovery: (recovery: Recovery) => string | undefined =
  native("mesh.writeRecovery");
export const readRecovery: (input: string, provider: KeyProvider) => Recovered =
  native("mesh.readRecovery");
