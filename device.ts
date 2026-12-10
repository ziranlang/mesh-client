import { native } from "ziran";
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

export const createDevice: (provider: DeviceProvider) => DeviceResult =
  native("mesh.createDevice");

// Entity and Habits share device.key, exactly 32 bytes encoded as 64 hex digits.
export const readDeviceSeed: (text: string, provider: DeviceProvider) => DeviceResult =
  native("mesh.readDeviceSeed");

// Breeze settings store the Monocypher secret as seed || public key.
export const readDeviceSettings: (
  settings: unknown,
  provider: DeviceProvider
) => DeviceResult = native("mesh.readDeviceSettings");

export const writeDeviceSettings: (
  identity: DeviceIdentity
) => DeviceSettings | undefined = native("mesh.writeDeviceSettings");
