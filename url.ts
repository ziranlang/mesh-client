import { service } from "ziran/host";

const mesh = service("mesh");

export function urlValid(text: string): boolean {
  return mesh("V" + text) === "1";
}

export function normalizeUrl(text: string): string | undefined {
  return mesh("N" + text) || undefined;
}

export function joinUrl(base: string, path: string): string | undefined {
  if (base.includes("\u0000")) {
    return undefined;
  }
  return mesh("J" + base + "\u0000" + path) || undefined;
}

export function joinWebSocketUrl(base: string, path: string): string | undefined {
  if (base.includes("\u0000")) {
    return undefined;
  }
  return mesh("W" + base + "\u0000" + path) || undefined;
}
