import { parseJson } from "ziran";
import { sha256 } from "../crypto/sha256";
import { isObject } from "../json/json";
import { byteLength } from "../text/utf8";
import { isHex } from "../bytes/hex";
import type { Header } from "../http/text";

// Existing Mesh result numbers are part of the client contract.
export type AuthCode = 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8;

export type TwoFactorRejection =
  "two-factor" | "two-factor-invalid" | "two-factor-rate-limit";

export function twoFactorRejection(
  status: number,
  error: unknown
): TwoFactorRejection | undefined {
  if (status === 401) {
    if (error === "2fa_required") {
      return "two-factor";
    }
    if (error === "invalid 2fa code") {
      return "two-factor-invalid";
    }
  }
  if (status === 429 && error === "2fa rate limit exceeded") {
    return "two-factor-rate-limit";
  }
  return undefined;
}

export interface Identity {
  accountId: string;
  publicKey: string;
  clientId: string;
  restore: boolean;
}

export type Signer = (message: string) => string | undefined;
export type PreparedLogin =
  { ok: true; body: string; headers: Header[] } | { ok: false; code: AuthCode };

export function accountIdentity(identity: Identity): boolean {
  return isHex(identity.accountId, 64) && isHex(identity.publicKey, 2624);
}

export function loginBody(identity: Identity, twoFactor = ""): string | undefined {
  if (
    !accountIdentity(identity) ||
    !identity.clientId.length ||
    identity.clientId.indexOf("\u0000") >= 0 ||
    !twoFactorCode(twoFactor)
  ) {
    return undefined;
  }
  const fields: Record<string, unknown> = {
    user_id_hash: identity.accountId,
    client_id: identity.clientId,
    public_key: identity.publicKey
  };
  if (identity.restore) {
    fields.restore = true;
  }
  if (twoFactor) {
    fields.two_factor_code = twoFactor;
  }
  const body = JSON.stringify(fields);
  return byteLength(body) < 4096 ? body : undefined;
}

export function challengePath(accountId: string): string | undefined {
  return isHex(accountId, 64)
    ? "/api/v1/sync/challenge?user_id=" + accountId
    : undefined;
}

export function twoFactorCode(value: string): boolean {
  if (value.length > 8192) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c < 33 || c > 126) {
      return false;
    }
  }
  return true;
}

export function normalizeTwoFactorCode(input: string): string {
  let code = "";
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    if (c !== 9 && c !== 32 && c !== 45) {
      code += input.charAt(i);
    }
  }
  if (isHex(code, 16)) {
    return code;
  }
  if (code.length !== 6) {
    return "";
  }
  for (let i = 0; i < code.length; i++) {
    const c = code.charCodeAt(i);
    if (c < 48 || c > 57) {
      return "";
    }
  }
  return code;
}

export function prepareLogin(
  identity: Identity,
  challenge: string,
  sign: Signer,
  twoFactor = "",
  twoFactorInBody = false
): PreparedLogin {
  if (!accountIdentity(identity)) {
    return { ok: false, code: 2 };
  }
  const body = loginBody(identity, twoFactorInBody ? twoFactor : "");
  if (body === undefined || !twoFactorCode(twoFactor)) {
    return { ok: false, code: 3 };
  }
  if (byteLength(challenge) >= 4096) {
    return { ok: false, code: 4 };
  }
  const parsed = parseJson(challenge);
  if (
    !parsed.ok ||
    !isObject(parsed.value) ||
    typeof parsed.value.nonce !== "string" ||
    !isHex(parsed.value.nonce, 64)
  ) {
    return { ok: false, code: 4 };
  }
  // Hash the exact outgoing body and sign the canonical current protocol only.
  const message =
    "mesh-sync-v1\nPOST\n/api/v1/sync/login\n" +
    sha256(body) +
    "\n" +
    parsed.value.nonce +
    "\n";
  const signature = sign(message);
  if (signature === undefined || !isHex(signature, 4840)) {
    return { ok: false, code: 5 };
  }
  const headers: Header[] = [
    { name: "Accept", value: "application/json" },
    { name: "Content-Type", value: "application/json" },
    { name: "X-Mesh-User", value: identity.accountId },
    { name: "X-Mesh-Signature", value: signature }
  ];
  if (twoFactor.length && !twoFactorInBody) {
    headers.push({ name: "X-Mesh-2FA", value: twoFactor });
  }
  return { ok: true, body, headers };
}
