import { native } from "ziran";
import type { Request, Result } from "../http/text";
import type { AuthCode, Identity, Signer, TwoFactorRejection } from "./auth";
import type { Session } from "./session";

/** The transport contract of the shared HTTP module, as the mesh layer uses
 * it: one Request in, one Result out per call. The types come from the HTTP
 * module's declared C types. */
export interface Transport {
  start: (request: Request) => Result;
  poll: (id: number) => Result;
  cancel: (id: number) => Result;
}

export interface LoginOptions {
  origin: string;
  identity: Identity;
  sign: Signer;
  now: () => number;
  twoFactor?: string;
  twoFactorInBody?: boolean;
  /** A grant from `startPasswordVerify`; sent only to nodes that list
   * `account-password-v1`. Omit it for the unchanged login body. */
  passwordGrant?: string;
}

export interface BoundSession {
  origin: string;
  accountId: string;
  clientId: string;
  value: Session;
}

export type LoginResult =
  | { state: "pending"; stage: "challenge" | "login" }
  | { state: "ready"; session: BoundSession }
  | { state: "cancelled" }
  | {
      state: "error";
      code: AuthCode;
      transport: string;
      twoFactor?: TwoFactorRejection;
    };

const start: (
  options: LoginOptions,
  transport: Transport
) => {
  poll: () => LoginResult;
  cancel: () => LoginResult;
} = native("mesh.startLogin");

export function startLogin(options: LoginOptions, transport: Transport) {
  const operation = start(options, transport);
  // Retain the caller's terminal object across WebAssembly boundary calls.
  let final: LoginResult | undefined;
  function read(action: () => LoginResult): LoginResult {
    if (final !== undefined) {
      return final;
    }
    const result = action();
    if (result.state !== "pending") {
      final = result;
    }
    return result;
  }
  return { poll: () => read(operation.poll), cancel: () => read(operation.cancel) };
}
