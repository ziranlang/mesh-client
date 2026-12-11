import { native } from "ziran";
import { formatUtc } from "../time/utc";
import { parseRfc3339 } from "../time/rfc3339";
import type { Page } from "../sync/inbox";
import type { Request } from "./inbe-store";
import type { RecordPolicy } from "./inbe-record";

export interface SyncPolicy extends RecordPolicy {
  // Callers that originally accepted omitted page metadata must opt in explicitly.
  requirePageEnvelope?: boolean;
}

// These protocol names are durable original bytes. Authentication and device
// transaction signatures belong to the transport, outside the encrypted body.
const seal: (
  request: Request,
  owner: string,
  client: string,
  key: number[],
  randomNonce: () => number[] | undefined,
  policy: RecordPolicy,
  format: (milliseconds: number) => string
) => string | undefined = native("mesh.inbeSealRequest");

const open: (
  reply: string,
  key: number[],
  policy: SyncPolicy,
  parse: (text: string) => number
) => Page | undefined = native("mesh.inbeOpenPage");

export function sealRequest(
  request: Request,
  owner: string,
  client: string,
  key: number[],
  randomNonce: () => number[] | undefined,
  policy: RecordPolicy
): string | undefined {
  return seal(request, owner, client, key, randomNonce, policy, formatUtc);
}

export function openPage(
  reply: string,
  key: number[],
  policy: SyncPolicy
): Page | undefined {
  return open(reply, key, policy, parseRfc3339);
}
