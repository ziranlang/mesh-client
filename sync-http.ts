import { start, poll, cancel } from "../http/text";
import { startRecords } from "./records";
import { startSync } from "./sync";
import type { SyncHost, SyncOptions } from "./sync";

export function sync(options: SyncOptions, host: SyncHost | null) {
  return startSync(options, host, startRecords, { start, poll, cancel });
}
