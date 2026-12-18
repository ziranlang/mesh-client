import { native } from "ziran";
import type { Identity, Signer } from "./auth";
import type { BoundSession, Transport } from "./login";

export interface AccountScope {
  readonly origin: string;
  readonly accountId: string;
  readonly clientId: string;
}

export interface AccountOptions extends AccountScope {
  session: BoundSession;
  now: () => number;
  timeout?: number;
  maxBytes?: number;
}

export interface DeletionOptions {
  origin: string;
  identity: Identity;
  sign: Signer;
  twoFactor?: string;
  timeout?: number;
}

export type AccountAction =
  | { kind: "two-factor-status" }
  | { kind: "two-factor-setup" }
  | { kind: "two-factor-confirm"; code: string; revokeOtherSessions?: boolean }
  | { kind: "two-factor-disable"; code: string; revokeOtherSessions?: boolean }
  | { kind: "two-factor-recovery"; code: string };

type AccountStage = "request" | "challenge" | "delete";
type AccountFailureCode = 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8;
export type AccountResult =
  | { state: "pending"; stage: AccountStage }
  | { state: "ready"; scope: AccountScope; code: 0; status: number; body: string }
  | { state: "cancelled"; scope: AccountScope; code: 6 }
  | {
      state: "error";
      scope: AccountScope;
      code: AccountFailureCode;
      transport: string;
      status: number;
      body: string;
    };

export interface AccountOperation {
  poll: () => AccountResult;
  cancel: () => AccountResult;
}

/** The reply headers come from the shared HTTP module's C objects; the mesh
 * layer reads only the body, so the header values stay opaque here. */
export type PreparedDeletion =
  { ok: true; body: string; headers: unknown[] } | { ok: false; code: 3 | 4 | 5 };

export const buildDeleteBody = native("mesh.buildDeleteBody") as (
  accountId: string,
  publicKey: string
) => string | undefined;

export const buildTwoFactorActionBody = native("mesh.buildTwoFactorActionBody") as (
  code: string,
  revokeOtherSessions: boolean
) => string | undefined;

export const prepareDelete = native("mesh.prepareDelete") as (
  accountId: string,
  publicKey: string,
  challenge: string,
  sign: Signer,
  twoFactor?: string
) => PreparedDeletion;

export const startDeletion = native("mesh.startDeletion") as (
  options: DeletionOptions,
  transport: Transport
) => AccountOperation;

export const startAccount = native("mesh.startAccount") as (
  options: AccountOptions,
  action: AccountAction,
  transport: Transport
) => AccountOperation;
