import { native } from "ziran";
import type { DocumentStorage } from "../storage/documents";

export type ClientId =
  | { state: "pending" }
  | { state: "ready"; id: string }
  | { state: "error"; error: string };

// Entity and account sync share the same installation identifier. A competing
// writer can win the write, so always reopen the durable value before use.
export const clientIdentity: (
  storage: DocumentStorage,
  random: () => string
) => { poll: () => ClientId } = native("mesh.clientIdentity");
