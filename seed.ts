// Released master-seed key separation. These functions never select an account,
// store a seed, generate randomness or bind a cryptographic host provider.
import { hkdfSha256 } from "../crypto/hkdf";
import { encodeUtf8 } from "../text/utf8";

const seedSalt = "mesh-master-seed-v1";

function label(value: string, maximum: number): boolean {
  if (!value.length || value.length > maximum) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (!(
      (c >= 97 && c <= 122) ||
      (c >= 48 && c <= 57) ||
      c === 45 ||
      c === 46 ||
      c === 95
    )) {
      return false;
    }
  }
  return true;
}

function derive(seed: number[], salt: string, info: string): number[] | undefined {
  if (seed.length !== 32) {
    return undefined;
  }
  return hkdfSha256(seed, encodeUtf8(salt), encodeUtf8(info), 32);
}

export function deriveEntityMasterKey(masterSeed: number[]): number[] | undefined {
  return derive(masterSeed, seedSalt, "mesh-entity-master-v1");
}

export function deriveEntityRecordKeyFromMaster(
  entityMaster: number[],
  kind: string
): number[] | undefined {
  return label(kind, 48)
    ? derive(entityMaster, "mesh-entity-v2", "records/" + kind)
    : undefined;
}

export function deriveAppKey(
  masterSeed: number[],
  appId: string,
  purpose: string
): number[] | undefined {
  return label(appId, 64) && label(purpose, 64)
    ? derive(masterSeed, seedSalt, "mesh-app-v1/" + appId + "/" + purpose)
    : undefined;
}

export function deriveDeviceSeed(
  masterSeed: number[],
  deviceId: string
): number[] | undefined {
  return label(deviceId, 64)
    ? derive(masterSeed, seedSalt, "mesh-device-v1/" + deviceId)
    : undefined;
}
