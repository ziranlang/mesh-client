import { native } from "ziran/host";
import type { AuthCode, TwoFactorRejection } from "./auth";

export interface Session {
  token: string;
  alias: string;
  aliasKnown: boolean;
  picture: number;
  pictureKnown: boolean;
  expiresIn: number;
  serverTime: number;
  loginTime: number;
  expiresAt: number;
}

export type AcceptedLogin =
  | { state: "ready"; session: Session }
  | { state: "error"; code: AuthCode; twoFactor?: TwoFactorRejection };

export const acceptLogin: (
  status: number,
  response: string,
  now: number
) => AcceptedLogin = native("mesh.acceptLogin");
export const sessionValid: (session: Session, now: number) => boolean =
  native("mesh.sessionValid");
