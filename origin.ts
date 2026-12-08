import { service } from "ziran/host";

const mesh = service("mesh");

// Entity's origin contract rejects user information, paths and request
// parameters. Plain HTTP is accepted on loopback.
export function nodeOrigin(text: string): string {
  return mesh("O" + text) ?? "";
}
