import { native, randomId } from "ziran";
import {
  generate as generateDevice,
  publicKey as devicePublicKey,
  sign as signDevice
} from "../ed25519/keys";
import { generate, publicKey, sign as signAccount, verify } from "../mldsa44/keys";
import type { AccountKeys } from "./keys";
import { login } from "./http";
import type { BoundSession } from "./login";
import { records } from "./records-http";
import type { DocumentStorage } from "../storage/documents";
import type { AccountSyncStore } from "./inbe-store";
import type { SyncPolicy } from "./inbe-wire";
import { now } from "../time/time";
import { formatUtc } from "../time/utc";
import { parseRfc3339 } from "../time/rfc3339";
import { clientIdentity } from "./client-id";
import {
  start as startHttp,
  poll as pollHttp,
  cancel as cancelHttp
} from "../http/text";
import type { BlobReadAuthorizationOperation } from "./blob";

export type { AccountSyncStore, Exchange, Request, Upload } from "./inbe-store";

const deviceKeys = {
  generate: generateDevice,
  publicKey: devicePublicKey,
  sign: signDevice
};
const accountKeys = { generate, publicKey, sign: signAccount, verify };

export interface AccountSync {
  frame: () => void;
  request: () => void;
  stop: () => void;
  session: () => BoundSession | undefined;
  // The argument selects the blob storage namespace. Authorization uses this
  // sync's original inbe app, account, session and held device identity.
  authorizeBlob: (
    appId: "entity" | "inbe",
    address: string
  ) => BlobReadAuthorizationOperation | undefined;
}

const start: (
  origin: string,
  keys: AccountKeys,
  storage: DocumentStorage,
  store: AccountSyncStore,
  current: () => boolean,
  change: (failed: boolean, refreshed: boolean) => void,
  policy: SyncPolicy,
  deps: unknown
) => AccountSync = native("mesh.inbeAccountSync");

export function accountSync(
  origin: string,
  keys: AccountKeys,
  storage: DocumentStorage,
  store: AccountSyncStore,
  current: () => boolean,
  change: (failed: boolean, refreshed: boolean) => void,
  policy: SyncPolicy
): AccountSync {
  return start(origin, keys, storage, store, current, change, policy, {
    clientRecord: clientIdentity(storage, randomId),
    login,
    records,
    now,
    formatUtc,
    parseRfc3339,
    deviceKeys,
    accountKeys,
    blobTransport: { start: startHttp, poll: pollHttp, cancel: cancelHttp }
  });
}
