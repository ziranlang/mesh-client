import { isHex } from "../bytes/hex";
import type { DocumentStorage, DocumentWrite } from "../storage/documents";

export type ClientId =
  | { state: "pending" }
  | { state: "ready"; id: string }
  | { state: "error"; error: string };

// Entity and account sync share the same installation identifier. A competing
// writer can win the write, so always reopen the durable value before use.
export function clientIdentity(storage: DocumentStorage, random: () => string) {
  let write: DocumentWrite | undefined;
  const name = "client.id";
  function poll(): ClientId {
    if (write !== undefined) {
      if (write.failed()) {
        write = undefined;
        return { state: "error", error: "write" };
      }
      if (!write.done() && !write.conflict()) {
        return { state: "pending" };
      }
      write = undefined;
      const saved = storage.read(name);
      return saved.ok && !saved.missing && isHex(saved.text, 32)
        ? { state: "ready", id: saved.text }
        : { state: "error", error: "client-id" };
    }
    const saved = storage.read(name);
    if (!saved.ok) {
      return !storage.failed() && !storage.ready()
        ? { state: "pending" }
        : { state: "error", error: "client-id" };
    }
    if (!saved.missing) {
      return isHex(saved.text, 32)
        ? { state: "ready", id: saved.text }
        : { state: "error", error: "client-id" };
    }
    const id = random();
    if (!isHex(id, 32)) {
      return { state: "error", error: "random" };
    }
    write = storage.writeIf(name, id, { missing: true });
    return write === undefined
      ? { state: "error", error: "write" }
      : { state: "pending" };
  }
  return { poll };
}
