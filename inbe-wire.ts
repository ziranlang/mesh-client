import { native } from "ziran";
import type { Page } from "../sync/inbox";
import type { Request } from "./inbe-store";
import type { RecordPolicy } from "./inbe-record";

export interface SyncPolicy extends RecordPolicy {
  // Callers that originally accepted omitted page metadata must opt in explicitly.
  requirePageEnvelope?: boolean;
}

// These protocol names are durable original bytes. Authentication and device
// transaction signatures belong to the transport, outside the encrypted body.
export const sealRequest: (
  request: Request,
  owner: string,
  client: string,
  key: number[],
  randomNonce: () => number[] | undefined,
  policy: RecordPolicy
) => string | undefined = native("mesh.inbeSealRequest");

export const openPage: (
  reply: string,
  key: number[],
  policy: SyncPolicy
) => Page | undefined = native("mesh.inbeOpenPage");
