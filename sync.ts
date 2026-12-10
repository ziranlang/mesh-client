import { native } from "ziran";
import type { Signer } from "./auth";
import type { BoundSession, Transport } from "./login";
import type {
  Device,
  RecordAccount,
  RecordCode,
  RecordOperation,
  RecordOptions,
  RegistrationHint
} from "./records";

// Host-persisted page state, scoped by the host to one account and node.
// The cursor is the raw JSON object last accepted by the node.
export interface SyncPageState {
  enabled: boolean;
  pending: boolean;
  cursor: string;
}

export interface RecordCursor {
  version: number;
  collection: string;
  id: string;
}
// Existing Mesh result numbers are part of the client contract.
export type SyncCode = RecordCode;
// Host callbacks: load the durable state, prepare the application body (the
// queued upload payload; zero maximum records during download-only pages),
// persist a state transition, and atomically merge one accepted response.
export interface SyncHost {
  load: (state: SyncPageState) => boolean;
  prepare: (maximumRecords: number) => string;
  save: (state: SyncPageState) => boolean;
  accept: (response: string, next: SyncPageState) => boolean;
}

export interface SyncOptions {
  origin: string;
  account: RecordAccount;
  appId: string;
  session: BoundSession;
  device: Device;
  sign: Signer;
  now: () => number;
  random: () => string | undefined;
  registered?: RegistrationHint;
  // Caller reply capacity for every page's sync reply (the original output
  // buffer): whole bytes from 1 to 5242880, default 5242880.
  maxBytes?: number;
  // Request body for the single-shot flow (host null); ignored when a host
  // prepares page bodies itself.
  body?: string;
}

export type SyncResult =
  | { state: "pending"; stage: "sync" }
  | {
      state: "ready";
      scope: { origin: string; accountId: string; appId: string };
      status: number;
      body: string;
      registration: RegistrationHint | null;
    }
  | { state: "cancelled" }
  | { state: "error"; code: SyncCode; transport: string };

export interface SyncOperation {
  poll: () => SyncResult;
  cancel: () => SyncResult;
}

export const parseRecordCursor: (text: string) => RecordCursor | undefined = native(
  "mesh.parseRecordCursor"
);
export const cursorAfter: (next: RecordCursor, previous: RecordCursor) => boolean =
  native("mesh.cursorAfter");
export const restartStaleSyncPage: (body: string, state: SyncPageState) => boolean =
  native("mesh.restartStaleSyncPage");
export const buildSyncPageRequest: (
  body: string,
  state: SyncPageState,
  limit: number,
  downloadOnly?: boolean
) => string | undefined = native("mesh.buildSyncPageRequest");
export const acceptSyncResponse: (
  body: string,
  response: string,
  state: SyncPageState,
  limit: number
) => SyncPageState | undefined = native("mesh.acceptSyncResponse");
const startFlow: (
  options: SyncOptions,
  host: SyncHost | null,
  start: (options: RecordOptions) => RecordOperation
) => SyncOperation = native("mesh.startSync");

export function startSync(
  options: SyncOptions,
  host: SyncHost | null,
  start: (options: RecordOptions, transport: Transport) => RecordOperation,
  transport: Transport
): SyncOperation {
  // Every page uses the caller's transport object across native polls.
  return startFlow(options, host, (page) => start(page, transport));
}
