import { native } from "ziran";
import type { BoundSession } from "./login";
import type { RegistrationHint } from "./records";

export interface SessionScope {
  origin: string;
  accountId: string;
  appId: string;
  clientId: string;
}

export interface SessionSettings {
  sync_auth_token: string;
  sync_auth_token_expires_at: string;
  sync_auth_server_time: string;
  sync_auth_login_local_time: string;
}

export interface RegistrationDevice {
  keyId: string;
  publicKey: string;
}

export interface MediaSessionKeys {
  token: string;
  expires: string;
  serverTime: string;
  loginTime: string;
}

export interface SavedSession {
  scope: SessionScope;
  settings: SessionSettings;
  registration?: string;
}

export interface RestoredSession {
  session: BoundSession;
  registered: RegistrationHint | undefined;
}

// A saved bearer is bound by the host's recorded scope. The legacy setting
// values themselves carry no provenance. Read them together with that scope.
export const readSession: (
  settings: unknown,
  stored: unknown,
  expected: SessionScope,
  now: number
) => BoundSession | undefined = native("mesh.readSession");

export const writeSession: (
  session: BoundSession,
  scope: SessionScope,
  now: number
) => SessionSettings | undefined = native("mesh.writeSession");

export const clearSessionSettings: () => SessionSettings = native(
  "mesh.clearSessionSettings"
);

// Breeze media tokens have their own account + node setting names. The host
// provides the app/client provenance when it maps those values to SessionSettings.
export const mediaSessionKeys: (scope: SessionScope) => MediaSessionKeys | undefined =
  native("mesh.mediaSessionKeys");

export const readRegistration: (
  text: string,
  scope: SessionScope,
  device: RegistrationDevice,
  now: number
) => RegistrationHint | undefined = native("mesh.readRegistration");

export const writeRegistration: (
  hint: RegistrationHint,
  scope: SessionScope,
  device: RegistrationDevice,
  now: number
) => string | undefined = native("mesh.writeRegistration");

export const restoreSession: (
  saved: SavedSession,
  expected: SessionScope,
  device: RegistrationDevice,
  now: number
) => RestoredSession | undefined = native("mesh.restoreSession");
