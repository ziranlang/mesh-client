// Explicit host adapter for the portable Mesh protocol. Importing this file
// selects the liboqs service on native targets and the interoperable Noble
// provider in browsers. Pure authorization/envelope imports remain host-free.
import {
  mlDsa44Verify,
  mlKem768KeyPair,
  mlKem768Encapsulate,
  mlKem768Decapsulate,
  randomBytes
} from "../oqs/keys";
import { decodeHex, isHex } from "../bytes/hex";
import { encodeUtf8 } from "../text/utf8";
import type { MlKem768Provider } from "./envelope";
import type { Verified } from "../mldsa44/keys";

export function mlKem768Provider(): MlKem768Provider {
  return {
    keygen: mlKem768KeyPair,
    encapsulate: mlKem768Encapsulate,
    decapsulate: mlKem768Decapsulate
  };
}

export function envelopeNonce(): number[] | undefined {
  return randomBytes(12);
}

export function verifyGrant(
  publicKey: string,
  message: string,
  signature: string
): Verified {
  if (!isHex(publicKey, 2624) || !isHex(signature, 4840)) {
    return { ok: true, valid: false };
  }
  const keyBytes = decodeHex(publicKey);
  const signatureBytes = decodeHex(signature);
  if (keyBytes === undefined || signatureBytes === undefined) {
    return { ok: true, valid: false };
  }
  const valid = mlDsa44Verify(keyBytes, encodeUtf8(message), signatureBytes);
  return valid === undefined
    ? { ok: false, error: "unavailable" }
    : { ok: true, valid };
}
