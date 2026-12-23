// Signed private blob reads use the same device registration and transaction
// bytes as the released Mesh client. The caller owns binary HTTP and scope changes.
import { native } from "ziran";
import type { AuthCode, Signer } from "./auth";
import type { BoundSession, Transport } from "./login";
import type { Device, RecordAccount } from "./records";

export interface BlobReadAuthorizationOptions {
  origin: string;
  account: RecordAccount;
  appId: string;
  session: BoundSession;
  device: Device;
  sign: Signer;
  now: () => number;
  random: () => string | undefined;
  path: string;
}

export type BlobReadAuthorizationResult =
  | { state: "pending"; stage: "registration" }
  | {
      state: "ready";
      scope: { origin: string; accountId: string; appId: string };
      url: string;
      headers: { name: string; value: string }[];
    }
  | { state: "cancelled" }
  | { state: "error"; code: AuthCode; transport: string };

export interface BlobReadAuthorizationOperation {
  poll: () => BlobReadAuthorizationResult;
  cancel: () => BlobReadAuthorizationResult;
}

// Registers the supplied device, then signs one exact blob GET. It performs no
// blob download, retry or account selection. Start the returned request promptly.
export const startBlobReadAuthorization: (
  options: BlobReadAuthorizationOptions,
  transport: Transport
) => BlobReadAuthorizationOperation = native("mesh.startBlobReadAuthorization");

/** Authorize one exact blob operation after device registration. PUT requires
 * the SHA-256 digest of the exact bytes the caller will transmit. POST has an empty
 * body and takes the blob's path followed by `/trash` or `/restore`. */
export interface BlobAuthorizationOptions extends BlobReadAuthorizationOptions {
  method: "GET" | "PUT" | "HEAD" | "POST";
  bodySha256?: string;
}

export const startBlobAuthorization: (
  options: BlobAuthorizationOptions,
  transport: Transport
) => BlobReadAuthorizationOperation = native("mesh.startBlobAuthorization");
