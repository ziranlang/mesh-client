import { start, poll, cancel } from "../http/text";
import { startRewardClaim } from "./rewards";
import type { RewardOptions } from "./rewards";

export function rewards(options: RewardOptions, reward: string) {
  return startRewardClaim(options, reward, { start, poll, cancel });
}
