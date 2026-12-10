import { start, poll, cancel } from "../http/text";
import { startSocial } from "./social";
import type { SocialOptions, SocialRequest } from "./social";

export function social(options: SocialOptions, request: SocialRequest) {
  return startSocial(options, request, { start, poll, cancel });
}
