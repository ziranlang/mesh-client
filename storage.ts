import { parseJson } from "ziran";
import { isHex } from "../bytes/hex";
import { sha256 } from "../crypto/sha256";
import { isObject } from "../json/json";
import { integer } from "../text/ascii";
import type { BoundSession } from "./login";
import { nodeOrigin } from "./origin";
import type { RegistrationHint } from "./records";
import { sessionValid } from "./session";
import type { Session } from "./session";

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

const maximumSeconds = 9007199254740991;
const registrationWindow = 3600;
// The original registration fields have fixed byte capacities. JSON escaping
// can expand the bytes sixfold. Leave room for field names and separators.
const registrationTextLimit = 6 * (511 + 64 + 64 + 128 + 64 + 64) + 256;

function positiveSeconds(value: number): boolean {
  return value > 0 && value <= maximumSeconds && Math.floor(value) === value;
}

function storedSeconds(text: unknown): number {
  if (
    typeof text !== "string" ||
    !text.length ||
    text.length > 18 ||
    text.charAt(0) === "-"
  ) {
    return 0;
  }
  const value = integer(text);
  return positiveSeconds(value) ? value : 0;
}

function plainField(text: string, limit: number): boolean {
  if (!text.length || text.length > limit) {
    return false;
  }
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 33 || c > 126 || c === 34 || c === 92) {
      return false;
    }
  }
  return true;
}

function scopeOrigin(scope: SessionScope): string {
  if (
    scope.origin.length > 512 ||
    !isHex(scope.accountId, 64) ||
    !plainField(scope.appId, 64) ||
    !plainField(scope.clientId, 128)
  ) {
    return "";
  }
  const origin = nodeOrigin(scope.origin);
  return origin.length <= 511 ? origin : "";
}

function sameScope(stored: unknown, expected: SessionScope, origin: string): boolean {
  return (
    origin !== "" &&
    isObject(stored) &&
    typeof stored.origin === "string" &&
    stored.origin.length <= 512 &&
    nodeOrigin(stored.origin) === origin &&
    stored.accountId === expected.accountId &&
    stored.appId === expected.appId &&
    stored.clientId === expected.clientId
  );
}

// A saved bearer is bound by the host's recorded scope. The legacy setting
// values themselves carry no provenance. Read them together with that scope.
export function readSession(
  settings: unknown,
  stored: unknown,
  expected: SessionScope,
  now: number
): BoundSession | undefined {
  const origin = scopeOrigin(expected);
  if (
    !sameScope(stored, expected, origin) ||
    !isObject(settings) ||
    typeof settings.sync_auth_token !== "string"
  ) {
    return undefined;
  }
  const expiresAt = storedSeconds(settings.sync_auth_token_expires_at);
  const serverTime = storedSeconds(settings.sync_auth_server_time);
  const loginTime = storedSeconds(settings.sync_auth_login_local_time);
  if (
    !serverTime ||
    !loginTime ||
    expiresAt <= loginTime ||
    expiresAt > maximumSeconds - 30
  ) {
    return undefined;
  }
  const value: Session = {
    token: settings.sync_auth_token,
    alias: "",
    aliasKnown: false,
    picture: 0,
    pictureKnown: false,
    expiresIn: expiresAt - loginTime + 30,
    serverTime,
    loginTime,
    expiresAt
  };
  if (!sessionValid(value, now)) {
    return undefined;
  }
  return { origin, accountId: expected.accountId, clientId: expected.clientId, value };
}

export function writeSession(
  session: BoundSession,
  scope: SessionScope,
  now: number
): SessionSettings | undefined {
  const origin = scopeOrigin(scope),
    value = session.value;
  if (
    !origin ||
    nodeOrigin(session.origin) !== origin ||
    session.accountId !== scope.accountId ||
    session.clientId !== scope.clientId ||
    !sessionValid(value, now) ||
    !positiveSeconds(value.expiresAt) ||
    !positiveSeconds(value.serverTime) ||
    !positiveSeconds(value.loginTime) ||
    value.expiresAt > maximumSeconds - 30
  ) {
    return undefined;
  }
  return {
    sync_auth_token: value.token,
    sync_auth_token_expires_at: String(value.expiresAt),
    sync_auth_server_time: String(value.serverTime),
    sync_auth_login_local_time: String(value.loginTime)
  };
}

export function clearSessionSettings(): SessionSettings {
  return {
    sync_auth_token: "",
    sync_auth_token_expires_at: "",
    sync_auth_server_time: "",
    sync_auth_login_local_time: ""
  };
}

// Breeze media tokens have their own account + node setting names. The host
// provides the app/client provenance when it maps those values to SessionSettings.
export function mediaSessionKeys(scope: SessionScope): MediaSessionKeys | undefined {
  const origin = scopeOrigin(scope);
  if (!origin) {
    return undefined;
  }
  const prefix =
    "sync_node_" + sha256(scope.accountId + "\n" + origin) + ".media_auth_";
  return {
    token: prefix + "token",
    expires: prefix + "expires",
    serverTime: prefix + "server_time",
    loginTime: prefix + "login_time"
  };
}

function registrationCurrent(
  hint: RegistrationHint,
  scope: SessionScope,
  device: RegistrationDevice,
  now: number
): boolean {
  const origin = scopeOrigin(scope);
  return (
    origin !== "" &&
    hint.server === origin &&
    hint.account === scope.accountId &&
    hint.app === scope.appId &&
    hint.client === scope.clientId &&
    isHex(device.keyId, 64) &&
    hint.device === device.keyId &&
    isHex(device.publicKey, 64) &&
    hint.publicKey === device.publicKey &&
    now >= 0 &&
    Math.floor(now) === now &&
    positiveSeconds(hint.expiresAt) &&
    hint.expiresAt > now &&
    hint.expiresAt - now <= registrationWindow
  );
}

export function readRegistration(
  text: string,
  scope: SessionScope,
  device: RegistrationDevice,
  now: number
): RegistrationHint | undefined {
  if (text.length > registrationTextLimit) {
    return undefined;
  }
  const decoded = parseJson(text);
  if (!decoded.ok || !isObject(decoded.value)) {
    return undefined;
  }
  const fields = decoded.value;
  if (
    typeof fields.server !== "string" ||
    typeof fields.account !== "string" ||
    typeof fields.app !== "string" ||
    typeof fields.client !== "string" ||
    typeof fields.device !== "string" ||
    typeof fields.public_key !== "string" ||
    typeof fields.expires_at !== "number"
  ) {
    return undefined;
  }
  const hint: RegistrationHint = {
    server: fields.server,
    account: fields.account,
    app: fields.app,
    client: fields.client,
    device: fields.device,
    publicKey: fields.public_key,
    expiresAt: fields.expires_at
  };
  return registrationCurrent(hint, scope, device, now) ? hint : undefined;
}

export function writeRegistration(
  hint: RegistrationHint,
  scope: SessionScope,
  device: RegistrationDevice,
  now: number
): string | undefined {
  if (!registrationCurrent(hint, scope, device, now)) {
    return undefined;
  }
  return JSON.stringify({
    server: hint.server,
    account: hint.account,
    app: hint.app,
    client: hint.client,
    device: hint.device,
    public_key: hint.publicKey,
    expires_at: hint.expiresAt
  });
}

export function restoreSession(
  saved: SavedSession,
  expected: SessionScope,
  device: RegistrationDevice,
  now: number
): RestoredSession | undefined {
  const session = readSession(saved.settings, saved.scope, expected, now);
  if (session === undefined) {
    return undefined;
  }
  const registered =
    typeof saved.registration === "string"
      ? readRegistration(saved.registration, expected, device, now)
      : undefined;
  return { session, registered };
}
