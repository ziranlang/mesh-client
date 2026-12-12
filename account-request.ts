import { native } from "ziran";
import type { AuthCode, Identity, Signer } from "./auth";
import type { BoundSession, Transport } from "./login";
import type { Session } from "./session";

export interface AccountRequestScope {
  readonly origin: string;
  readonly accountId: string;
  readonly clientId: string;
}

export interface AccountRequestOptions {
  origin: string;
  identity: Identity;
  session: BoundSession;
  sign: Signer;
  now: () => number;
  timeout?: number;
  maxBytes?: number;
}

export interface AccountRequest {
  method: "GET" | "POST" | "PUT" | "DELETE";
  path: string;
  body?: string;
  timeout?: number;
  maxBytes?: number;
}

export type AccountRequestStage = "challenge" | "login" | "bearer";
export type AccountRequestResult =
  | { state: "pending"; stage: AccountRequestStage }
  | { state: "ready"; scope: AccountRequestScope; status: number; body: string }
  | { state: "cancelled"; scope: AccountRequestScope; code: 6 }
  | {
      state: "error";
      scope: AccountRequestScope;
      code: AuthCode;
      status: number;
      transport: string;
      /** Bounded application response, omitted for transport and authentication failures. */
      body?: string;
    };

export interface AccountRequestOperation {
  poll: () => AccountRequestResult;
  cancel: () => AccountRequestResult;
}

interface AccountRequestHost extends Transport {
  now: () => number;
  readSigner: () => Signer;
  readSession: () => BoundSession;
  writeSession: (session: Session) => void;
  rememberResult: (result: AccountRequestResult) => void;
}

const start: (
  options: AccountRequestOptions,
  request: AccountRequest,
  host: AccountRequestHost
) => AccountRequestOperation = native("mesh.startAccountRequest");

export function startAccountRequest(
  options: AccountRequestOptions,
  request: AccountRequest,
  transport: Transport
): AccountRequestOperation {
  let final: AccountRequestResult | undefined;
  const operation = start(options, request, {
    now: () => options.now(),
    readSigner: () => options.sign,
    readSession: () => options.session,
    writeSession: (session) => {
      options.session.value = session;
    },
    rememberResult: (result) => {
      final = result;
    },
    start: (request) => transport.start(request),
    poll: (id) => transport.poll(id),
    cancel: (id) => transport.cancel(id)
  });
  function read(action: () => AccountRequestResult): AccountRequestResult {
    if (final !== undefined) {
      return final;
    }
    const result = action();
    return result.state === "pending" ? result : (final ?? result);
  }
  return { poll: () => read(operation.poll), cancel: () => read(operation.cancel) };
}
