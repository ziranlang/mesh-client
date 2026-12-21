import { native } from "ziran";

// Existing Mesh result numbers are part of the client contract.
export type AuthCode = 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8;

export type TwoFactorRejection =
  "two-factor" | "two-factor-invalid" | "two-factor-rate-limit";

export interface Identity {
  accountId: string;
  publicKey: string;
  clientId: string;
  restore: boolean;
}

export type Signer = (message: string) => string | undefined;
/** The reply headers come from the shared HTTP module's C objects; the mesh
 * layer reads only the body, so the header values stay opaque here. */
export type PreparedLogin =
  { ok: true; body: string; headers: unknown[] } | { ok: false; code: AuthCode };

export const twoFactorRejection: (
  status: number,
  error: unknown
) => TwoFactorRejection | undefined = native("mesh.twoFactorRejection");
export const accountIdentity: (identity: Identity) => boolean =
  native("mesh.accountIdentity");
export const loginBody: (identity: Identity, twoFactor?: string) => string | undefined =
  native("mesh.loginBody");
export const challengePath: (accountId: string) => string | undefined =
  native("mesh.challengePath");
export const twoFactorCode: (value: string) => boolean = native("mesh.twoFactorCode");
export const normalizeTwoFactorCode: (input: string) => string = native(
  "mesh.normalizeTwoFactorCode"
);
export const prepareLogin: (
  identity: Identity,
  challenge: string,
  sign: Signer,
  twoFactor?: string,
  twoFactorInBody?: boolean,
  passwordGrant?: string
) => PreparedLogin = native("mesh.prepareLogin");
