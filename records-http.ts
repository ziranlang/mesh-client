import { start, poll, cancel } from "../http/text";
import { startRecords } from "./records";
import type { RecordOptions } from "./records";

export function records(options: RecordOptions) {
  return startRecords(options, { start, poll, cancel });
}
