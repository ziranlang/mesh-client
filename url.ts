import { native } from "ziran/host";

export const urlValid: (text: string) => boolean = native("mesh.urlValid");
export const normalizeUrl: (text: string) => string | undefined =
  native("mesh.normalizeUrl");
export const joinUrl: (base: string, path: string) => string | undefined =
  native("mesh.joinUrl");
export const joinWebSocketUrl: (base: string, path: string) => string | undefined =
  native("mesh.joinWebSocketUrl");
