import { native } from "ziran/host";
import type {
  Generated,
  PublicKey,
  Signature,
  Verified,
  Failure
} from "../mldsa44/keys";
import type { Signer } from "./auth";

export interface AccountKeys {
  accountId: string;
  publicKey: string;
  privateKey: string;
}

export interface KeyProvider {
  generate: () => Generated;
  publicKey: (privateKey: string) => PublicKey;
  sign: (privateKey: string, message: string) => Signature;
  verify: (publicKey: string, message: string, signature: string) => Verified;
}

export type KeysResult = { ok: true; keys: AccountKeys } | Failure;

export const publicId: (publicKey: string) => string | undefined =
  native("mesh.publicId");
export const validate: (keys: AccountKeys, provider: KeyProvider) => KeysResult =
  native("mesh.validateKeys");
export const createKeys: (provider: KeyProvider) => KeysResult =
  native("mesh.createKeys");
export const readKeys: (text: string, provider: KeyProvider) => KeysResult =
  native("mesh.readKeys");
export const writeKeys: (keys: AccountKeys) => string | undefined =
  native("mesh.writeKeys");
export const accountSigner: (keys: AccountKeys, provider: KeyProvider) => Signer =
  native("mesh.accountSigner");
