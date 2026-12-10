import { native } from "ziran/host";

export const deriveEntityMasterKey: (masterSeed: number[]) => number[] | undefined =
  native("mesh.deriveEntityMasterKey");
export const deriveEntityRecordKeyFromMaster: (
  entityMaster: number[],
  kind: string
) => number[] | undefined = native("mesh.deriveEntityRecordKeyFromMaster");
export const deriveAppKey: (
  masterSeed: number[],
  appId: string,
  purpose: string
) => number[] | undefined = native("mesh.deriveAppKey");
export const deriveDeviceSeed: (
  masterSeed: number[],
  deviceId: string
) => number[] | undefined = native("mesh.deriveDeviceSeed");
