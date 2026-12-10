import { native } from "ziran";
import type { AuthCode, Identity, Signer } from "./auth";
import type { BoundSession, Transport } from "./login";
import type { Session } from "./session";

export type SocialCode = AuthCode;

export interface SocialScope {
  readonly origin: string;
  readonly accountId: string;
  readonly clientId: string;
}

export interface SocialOptions {
  origin: string;
  appId: string;
  identity: Identity;
  session: BoundSession;
  sign: Signer;
  now: () => number;
  timeout?: number;
  maxBytes?: number;
}

export type SocialRequest =
  | { kind: "send-friend-request"; target: string }
  | { kind: "friend-action"; requestId: string; action: string }
  | { kind: "remove-friend"; friendId: string }
  | { kind: "friend-requests" }
  | { kind: "friends" }
  | { kind: "friend-stats"; practice: string; metric: string }
  | { kind: "register-alias"; alias: string };
export type SocialStage = "challenge" | "login" | "bearer";
export type SocialResult =
  | { state: "pending"; stage: SocialStage }
  | { state: "ready"; scope: SocialScope; status: number; body: string }
  | { state: "cancelled"; scope: SocialScope; code: 6 }
  | { state: "error"; scope: SocialScope; code: SocialCode; transport: string };

export interface SocialOperation {
  poll: () => SocialResult;
  cancel: () => SocialResult;
}

export const normalizeFriendTarget: (target: string) => string | undefined = native(
  "mesh.normalizeFriendTarget"
);
export const buildFriendRequestBody: (target: string) => string | undefined = native(
  "mesh.buildFriendRequestBody"
);
export const buildFriendStatsPath: (
  appId: string,
  practice: string,
  metric: string
) => string | undefined = native("mesh.buildFriendStatsPath");
export const buildFriendActionPath: (
  requestId: string,
  action: string
) => string | undefined = native("mesh.buildFriendActionPath");
export const buildFriendPath: (friendId: string) => string | undefined =
  native("mesh.buildFriendPath");
export const buildAliasBody: (accountId: string, alias: string) => string | undefined =
  native("mesh.buildAliasBody");

interface SocialHost extends Transport {
  now: () => number;
  readSession: () => BoundSession;
  writeSession: (value: Session) => void;
}

const start: (
  options: SocialOptions,
  request: SocialRequest,
  host: SocialHost
) => SocialOperation = native("mesh.startSocial");

export function startSocial(
  options: SocialOptions,
  request: SocialRequest,
  transport: Transport
): SocialOperation {
  // Access the caller's current session and transport across native polls.
  return start(options, request, {
    now: () => options.now(),
    readSession: () => options.session,
    writeSession: (value) => {
      options.session.value = value;
    },
    start: (outgoing) => transport.start(outgoing),
    poll: (id) => transport.poll(id),
    cancel: (id) => transport.cancel(id)
  });
}
