import { native } from "ziran";
import type { AuthCode, Identity, Signer, TwoFactorRejection } from "./auth";
import type { Session } from "./session";

/** The transport contract of the shared HTTP module, as the mesh layer uses
 * it: one request object in, one polled operation out. The compiler's export
 * table types each callable; this interface states only the call shape. */
export interface Transport {
  start: (request: object) => unknown;
  poll: (id: number) => unknown;
  cancel: (id: number) => unknown;
}

export interface LoginOptions {
  origin: string;
  identity: Identity;
  sign: Signer;
  now: () => number;
  twoFactor?: string;
  twoFactorInBody?: boolean;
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
