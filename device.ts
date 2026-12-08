import { decodeHex, encodeHex, isHex } from "../bytes/hex";
import { digestSha256 } from "../crypto/sha256";
import { isObject } from "../json/json";
import { equalIgnoringCase } from "../text/ascii";
import type { Failure, Generated, PublicKey, Signature } from "../ed25519/keys";
import type { Device } from "./records";

export interface DeviceProvider {
  generate: () => Generated;
  publicKey: (privateKey: string) => PublicKey;
  sign: (privateKey: string, message: string) => Signature;
}

export interface DeviceIdentity {
  device: Device;
  exportSeed: () => string | undefined;
  release: () => void;
}

export type DeviceResult = { ok: true; identity: DeviceIdentity } | Failure;

export interface DeviceSettings {
  sync_device_private_key: string;
  sync_device_public_key: string;
  sync_device_key_id: string;
}

function openDevice(
  seed: string,
  provider: DeviceProvider,
  expectedPublic?: string,
  expectedId?: string
): DeviceResult {
  if (!isHex(seed, 64)) {
    return { ok: false, error: "format" };
  }
  const derived = provider.publicKey(seed);
  if (!derived.ok) {
    return derived;
  }
  if (!isHex(derived.publicKey, 64)) {
    return { ok: false, error: "key" };
  }
  const bytes = decodeHex(derived.publicKey);
  if (bytes === undefined) {
    return { ok: false, error: "key" };
  }
  const digest = digestSha256(bytes);
  if (digest === undefined) {
    return { ok: false, error: "key" };
  }
  const publicKey = encodeHex(bytes),
    keyId = encodeHex(digest);
  if (
    (expectedPublic !== undefined && !equalIgnoringCase(expectedPublic, publicKey)) ||
    (expectedId !== undefined && expectedId !== keyId)
  ) {
    return { ok: false, error: "key" };
  }

  const secret = decodeHex(seed);
  if (secret === undefined) {
    return { ok: false, error: "format" };
  }
  let privateKey: string | undefined = encodeHex(secret);
  for (let i = 0; i < secret.length; i++) {
    secret[i] = 0;
  }
  const sign = provider.sign;
  const device: Device = {
    keyId,
    publicKey,
    sign: (message: string) => {
      if (privateKey === undefined || !message.length) {
        return undefined;
      }
      const result = sign(privateKey, message);
      return result.ok && isHex(result.signature, 128) ? result.signature : undefined;
    }
  };
  return {
    ok: true,
    identity: {
      device,
      exportSeed: () => privateKey,
      release: () => {
        privateKey = undefined;
      }
    }
  };
}

export function createDevice(provider: DeviceProvider): DeviceResult {
  const generated = provider.generate();
  return generated.ok
    ? openDevice(generated.keys.privateKey, provider, generated.keys.publicKey)
    : generated;
}

// Entity and Habits share device.key, exactly 32 bytes encoded as 64 hex digits.
export function readDeviceSeed(text: string, provider: DeviceProvider): DeviceResult {
  return openDevice(text, provider);
}

// Breeze settings store the Monocypher secret as seed || public key.
export function readDeviceSettings(
  settings: unknown,
  provider: DeviceProvider
): DeviceResult {
  if (!isObject(settings)) {
    return { ok: false, error: "format" };
  }
  const secret = settings.sync_device_private_key,
    publicKey = settings.sync_device_public_key;
  const keyId = settings.sync_device_key_id;
  if (
    typeof secret !== "string" ||
    !isHex(secret, 128) ||
    typeof publicKey !== "string" ||
    !isHex(publicKey, 64) ||
    typeof keyId !== "string" ||
    !isHex(keyId, 64)
  ) {
    return { ok: false, error: "format" };
  }
  if (!equalIgnoringCase(secret.slice(64), publicKey)) {
    return { ok: false, error: "key" };
  }
  return openDevice(secret.slice(0, 64), provider, publicKey, keyId);
}

export function writeDeviceSettings(
  identity: DeviceIdentity
): DeviceSettings | undefined {
  const seed = identity.exportSeed();
  if (seed === undefined) {
    return undefined;
  }
  return {
    sync_device_private_key: seed + identity.device.publicKey,
    sync_device_public_key: identity.device.publicKey,
    sync_device_key_id: identity.device.keyId
  };
}
