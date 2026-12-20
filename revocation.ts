import { buildDeviceRevocationBody as build } from "./revocation.c";
import type { Signer } from "./auth";

export interface DeviceRevocation {
  accountId: string;
  appId: string;
  deviceId: string;
  nonce: string;
  expiresAt: number;
}
/** Exact existing server message, signed by the existing account key. Caller
 * sends DELETE /api/v1/account/devices with the current bearer session. */
export const buildDeviceRevocationBody = build as (
  options: DeviceRevocation,
  sign: Signer
) => string | undefined;
