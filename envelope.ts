// Released envelope for approved collection keys: an ML-KEM-768 encapsulation
// of the collection key under the grant recipient, sealed with
// ChaCha20-Poly1305 over the grant-bound AAD, ported from the released Mesh
// client (git.waozi.xyz/ziranlang/mesh-client 490dd30: envelope.zi). Legacy
// daochi-* protocol constants below are released bytes; keep them unchanged.
// Importing this module binds no host: the ML-KEM-768 provider and the nonce
// random source are injected.
import { native } from "ziran";
import type { Grant, GrantScope } from "./authorization";

// The original oqs ML-KEM-768 contract over number[] bytes.
export interface MlKem768Keys {
  public_key: number[];
  secret_key: number[];
}

export interface MlKem768Encapsulation {
  ciphertext: number[];
  shared_secret: number[];
}

export interface MlKem768Provider {
  keygen: () => MlKem768Keys | undefined;
  encapsulate: (publicKey: number[]) => MlKem768Encapsulation | undefined;
  decapsulate: (ciphertext: number[], secretKey: number[]) => number[] | undefined;
}

export interface EncryptionKeys {
  public_key: number[];
  secret_key: number[];
}

const generateEncryptionKeys: (kem: MlKem768Provider) => MlKem768Keys | undefined =
  native("mesh.createEncryptionKeys");

export function createEncryptionKeys(
  kem: MlKem768Provider
): EncryptionKeys | undefined {
  // Keep the provider's arrays aliased to the returned pair across the native boundary.
  const keys = generateEncryptionKeys(kem);
  return keys === undefined
    ? undefined
    : { public_key: keys.public_key, secret_key: keys.secret_key };
}

export const encryptionPublicHex: (keys: EncryptionKeys) => string = native(
  "mesh.encryptionPublicHex"
);
export const clearEncryptionKeys: (keys: EncryptionKeys) => void = native(
  "mesh.clearEncryptionKeys"
);
export const buildEnvelopeAAD: (grant: Grant, scope: GrantScope) => string | undefined =
  native("mesh.buildEnvelopeAAD");
export const sealCollectionKey: (
  grant: Grant,
  scope: GrantScope,
  collection_key: number[],
  kem: MlKem768Provider,
  random: () => number[] | undefined
) => string | undefined = native("mesh.sealCollectionKey");
export const openCollectionKey: (
  grant: Grant,
  scope: GrantScope,
  keys: EncryptionKeys,
  kem: MlKem768Provider
) => number[] | undefined = native("mesh.openCollectionKey");
