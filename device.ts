import { native } from "ziran";
import type { Failure, Generated, PublicKey, Signature } from "../mldsa44/keys";
import type { Device } from "./records";

export interface DeviceProvider {
  generate: () => Generated;
  publicKey: (privateKey: string) => PublicKey;
  sign: (privateKey: string, message: string) => Signature;
}

export interface DeviceIdentity {
  device: Device;
  exportPrivateKey: () => string | undefined;
  release: () => void;
}

export type DeviceResult = { ok: true; identity: DeviceIdentity } | Failure;

export interface DeviceSettings {
  sync_device_mldsa44_private_key: string;
  sync_device_mldsa44_public_key: string;
  sync_device_mldsa44_key_id: string;
}

export const createDevice: (provider: DeviceProvider) => DeviceResult =
  native("mesh.createDevice");

// Entity and Habits share device.mldsa44.key, the expanded ML-DSA-44 private key in hex.
export const readDevicePrivateKey: (
  text: string,
  provider: DeviceProvider
) => DeviceResult = native("mesh.readDevicePrivateKey");

// Current Breeze settings are independent of older installations.
export const readDeviceSettings: (
  settings: unknown,
  provider: DeviceProvider
) => DeviceResult = native("mesh.readDeviceSettings");

export const writeDeviceSettings: (
  identity: DeviceIdentity
) => DeviceSettings | undefined = native("mesh.writeDeviceSettings");
