// Remote sync events are transport independent. The host opens the WebSocket
// and returns one bounded JSON event through the injected receive callback;
// this module builds the event URL, parses the event, and preserves the
// original two-attempt lifetime with one fresh login after a rejected token
// (git.waozi.xyz/ziranlang/mesh-client 490dd30: events.zi, url.zi).
import { native } from "ziran";
import type { AuthCode } from "./auth";
import type { BoundSession } from "./login";
import type { Session } from "./session";

export type EventKind = "invalid" | "ready" | "changed";

export interface RemoteEvent {
  kind: EventKind;
  serverVersion: number;
}
// One bounded receive attempt: ok mirrors the original transport result and
// status the HTTP-style status it reported. The returned body stays within
// 4,095 UTF-8 bytes, the original receive buffer bound.
export type EventReceiveResult = { ok: boolean; status: number; body: string };
export type ReceiveEvent = (url: string, token: string) => EventReceiveResult;
// A fresh explicit login for a cleared session; the returned session carries
// its locally computed expiry, like the original EnsureSession exchange.
export type EventLoginResult =
  { state: "ready"; session: Session } | { state: "error"; code: AuthCode };
export type EventLogin = () => EventLoginResult;

export interface EventOptions {
  origin: string;
  accountId: string;
  session: BoundSession;
  now: () => number;
  receive: ReceiveEvent;
  login: EventLogin;
}

export type EventResult =
  { state: "ready"; event: RemoteEvent } | { state: "error"; code: AuthCode };

export const eventUrl: (serverUrl: string) => string | undefined =
  native("mesh.eventUrl");
export const parseRemoteEvent: (json: string, accountId: string) => RemoteEvent =
  native("mesh.parseRemoteEvent");

interface EventHost {
  now: () => number;
  readAccount: () => string;
  readSession: () => Session;
  writeSession: (session: Session) => void;
  refreshSession: () => AuthCode | undefined;
  receive: ReceiveEvent;
}

const wait: (origin: string, host: EventHost) => EventResult =
  native("mesh.waitForEvent");

export function waitForEvent(options: EventOptions): EventResult {
  return wait(options.origin, {
    now: () => options.now(),
    readAccount: () => options.accountId,
    readSession: () => options.session.value,
    writeSession: (session) => {
      options.session.value = session;
    },
    refreshSession: () => {
      const result = options.login();
      if (result.state === "error") {
        return result.code;
      }
      // Install the original session object in the caller's live binding.
      options.session.value = result.session;
      return undefined;
    },
    receive: (url, token) => options.receive(url, token)
  });
}
