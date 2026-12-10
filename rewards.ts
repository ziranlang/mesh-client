// Rewards an account claims from its node, such as a game's secret chest.
// The node keeps the catalog and gives each reward to an account once: a
// client names only the reward, never an amount, and reads back whether this
// claim credited it. Claiming again is safe and credits nothing. The wire
// values mirror the mesh client used by Entity and Habits
// (git.waozi.xyz/ziranlang/mesh-client 490dd30: rewards.zi with the bearer
// request lifetime from client.zi and async_client.zi).
import { native } from "ziran";
import type { AuthCode, Identity, Signer } from "./auth";
import type { BoundSession, Transport } from "./login";
import type { Session } from "./session";

export type RewardCode = AuthCode;

export interface RewardScope {
  readonly origin: string;
  readonly accountId: string;
  readonly clientId: string;
}

export interface RewardOptions {
  origin: string;
  identity: Identity;
  session: BoundSession;
  sign: Signer;
  now: () => number;
  timeout?: number;
  maxBytes?: number;
}

export interface RewardClaim {
  // Dew in integer millionths: what the reward gives, and the account's
  // balance after the claim.
  units: number;
  balance: number;
  // Whether this claim credited the account; false when it had the reward.
  credited: boolean;
}

export type RewardStage = "challenge" | "login" | "bearer";
export type RewardResult =
  | { state: "pending"; stage: RewardStage }
  | {
      state: "ready";
      scope: RewardScope;
      status: number;
      claim: RewardClaim;
      body: string;
    }
  | { state: "cancelled"; scope: RewardScope; code: 6 }
  | { state: "error"; scope: RewardScope; code: RewardCode; transport: string };

export interface RewardOperation {
  poll: () => RewardResult;
  cancel: () => RewardResult;
}

export const rewardNameValid: (reward: string) => boolean =
  native("mesh.rewardNameValid");
export const buildRewardBody: (reward: string) => string | undefined =
  native("mesh.buildRewardBody");
export const parseRewardClaim: (json: string) => RewardClaim | undefined = native(
  "mesh.parseRewardClaim"
);

interface RewardHost extends Transport {
  now: () => number;
  readSigner: () => Signer;
  readSession: () => BoundSession;
  writeSession: (session: Session) => void;
  rememberResult: (result: RewardResult) => void;
}

const start: (
  options: RewardOptions,
  reward: string,
  host: RewardHost
) => RewardOperation = native("mesh.startRewardClaim");

const zeroClaim: RewardClaim = { units: 0, balance: 0, credited: false };

export function startRewardClaim(
  options: RewardOptions,
  reward: string,
  transport: Transport
): RewardOperation {
  let final: RewardResult | undefined;
  const operation = start(options, reward, {
    now: () => options.now(),
    readSigner: () => options.sign,
    readSession: () => options.session,
    writeSession: (session) => {
      options.session.value = session;
    },
    rememberResult: (result) => {
      if (result.state === "ready" && result.claim === undefined) {
        // Keep the shared claim in TypeScript so native proxies preserve its identity.
        final = {
          state: "ready",
          scope: result.scope,
          status: result.status,
          claim: zeroClaim,
          body: result.body
        };
      } else {
        final = result;
      }
    },
    start: (request) => transport.start(request),
    poll: (id) => transport.poll(id),
    cancel: (id) => transport.cancel(id)
  });
  function read(action: () => RewardResult): RewardResult {
    if (final !== undefined) {
      return final;
    }
    const result = action();
    return result.state === "pending" ? result : (final ?? result);
  }
  return { poll: () => read(operation.poll), cancel: () => read(operation.cancel) };
}
