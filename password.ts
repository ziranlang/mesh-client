import { native } from "ziran";
import type { TwoFactorRejection } from "./auth";
import type { AccountKeys, KeyProvider } from "./keys";
import type { BoundSession, Transport } from "./login";

/** The Argon2id provider contract of `ziran/argon2id/derive`. */
export interface PasswordDerivation {
  start: (
    password: number[],
    salt: number[],
    options: { memoryKiB: number; passes: number; lanes: number; length: number }
  ) =>
    | { state: "started"; id: number }
    | { state: "done"; bytes: number[] }
    | { state: "error"; error: string };
  poll: (
    id: number
  ) =>
    | { state: "pending" }
    | { state: "done"; bytes: number[] }
    | { state: "cancelled" }
    | { state: "error"; error: string };
  cancel: (id: number) => unknown;
}

export type PasswordError =
  | "origin"
  | "name"
  | "client"
  | "account"
  | "password-text"
  | "password"
  | "no-password"
  | "password-exists"
  | "username-invalid"
  | "username-taken"
  | "username-reserved"
  | "username-premium"
  | "username-mismatch"
  | "rate-limit"
  | "unavailable"
  | "derivation"
  | "session"
  | "node"
  | "protocol"
  | TwoFactorRejection;

export interface PasswordOperation<T> {
  poll: () => T;
  cancel: () => T;
}

type Pending = { state: "pending" } | { state: "cancelled" };
type Failed = { state: "error"; error: PasswordError };

export interface PasswordGrant {
  state: "ready";
  accountId: string;
  alias: string;
  grant: string;
  expiresAt: number;
}

export interface VerifyOptions {
  origin: string;
  name: string;
  password: string;
  clientId: string;
  derivation: PasswordDerivation;
}

interface SignedOptions {
  origin: string;
  keys: AccountKeys;
  provider: KeyProvider;
  clientId: string;
  /** 32 lowercase hex; reuse it when retrying the same request. */
  operationId: string;
  derivation: PasswordDerivation;
  now: () => number;
  twoFactor?: string;
}

export interface EnrollOptions extends SignedOptions {
  /** Empty keeps the account's current alias, or none. */
  username: string;
  /** 32 lowercase hex chosen for this credential; reuse it when retrying. */
  salt: string;
  password: string;
}

export interface ChangeOptions extends SignedOptions {
  password: string;
  newPassword: string;
  newSalt: string;
}

/** True for 1-1024 UTF-8 bytes without unpaired surrogates. */
export const passwordText: (password: string) => boolean = native("mesh.passwordText");
/** The node's canonical sign-in name, or undefined for an invalid name. */
export const passwordName: (name: string) => string | undefined =
  native("mesh.passwordName");
/** SHA-256("mesh-account-password-v1\n" || derived) as lowercase hex. */
export const passwordProof: (derived: number[]) => string | undefined =
  native("mesh.passwordProof");

/** Salt lookup, Argon2id and password check. The grant is single-use, bound to
 * this origin, account and client, and lasts five minutes. It never opens
 * records or starts sync; pass it to `startLogin` with the account's key. */
export const startPasswordVerify: (
  options: VerifyOptions,
  transport: Transport
) => PasswordOperation<Pending | Failed | PasswordGrant> = native(
  "mesh.startPasswordVerify"
);

/** Registers the signing key's account, claims a free username when it has
 * none, stores the credential and signs in. */
export const startPasswordEnroll: (
  options: EnrollOptions,
  transport: Transport
) => PasswordOperation<
  Pending | Failed | { state: "ready"; session: BoundSession }
> = native("mesh.startPasswordEnroll");

/** Replaces the credential; the node revokes the account's other sessions. */
export const startPasswordChange: (
  options: ChangeOptions,
  transport: Transport
) => PasswordOperation<Pending | Failed | { state: "changed" }> = native(
  "mesh.startPasswordChange"
);

/** Revokes exactly this session's bearer token on its node. */
export const startLogout: (
  options: { origin: string; session: BoundSession },
  transport: Transport
) => PasswordOperation<Pending | Failed | { state: "done" }> =
  native("mesh.startLogout");

/** Reads the node's capabilities; `password` means `account-password-v1`. */
export const startNodeCapabilities: (
  options: { origin: string },
  transport: Transport
) => PasswordOperation<Pending | Failed | { state: "ready"; password: boolean }> =
  native("mesh.startNodeCapabilities");
