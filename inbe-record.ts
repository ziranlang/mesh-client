import { native } from "ziran";
import type { RemoteWrite } from "../sync/inbox";
import type { Upload } from "./inbe-store";

export type RecordScope = (collection: string, id: unknown) => boolean;
export type RecordOpener = (
  value: Record<string, unknown>
) => { ok: boolean; record: RemoteWrite | undefined } | undefined;

export interface RecordPolicy {
  accepts: RecordScope;
  open?: RecordOpener;
  freeNoteCollection?: string;
}

export const recordKeyId = "breathing-main-1";

export interface EncryptedRecord {
  collection: string;
  id: string;
  key_id: string;
  updated_at: string;
  schema_version: number;
  deleted_at?: number;
  nonce?: string;
  ciphertext?: string;
  content_hash?: string;
  free_bytes?: number;
}

export const recordKey: (accountSecret: number[]) => number[] | undefined =
  native("mesh.inbeRecordKey");

export const sealRecord: (
  record: Upload,
  key: number[],
  nonce: number[],
  policy: RecordPolicy
) => EncryptedRecord | undefined = native("mesh.inbeSealRecord");

export const openRecord: (
  key: number[],
  value: unknown,
  policy: RecordPolicy
) => { ok: boolean; record: RemoteWrite | undefined } = native("mesh.inbeOpenRecord");
