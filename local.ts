import {
  mesh_local_policy,
  mesh_pinned_transport,
  mesh_pinned_binary_transport
} from "./local.c";
import type { Transport } from "./login";
import type { ExecuteBinaryRequest, BinaryExecuteResult, Result } from "../http/text";

export interface PinnedLocalOptions {
  origin: string;
  nodeId: string;
  blockedApps: string[];
  current: () => boolean;
}

/** Released node identity and outward replication checks. No I/O or crypto. */
export const localNodePolicy = mesh_local_policy as (
  json: string,
  nodeId: string,
  blockedApps: string[]
) => boolean;

/** Probe the pinned loopback node before every request, prohibit outward app
 * replication and redirects, and ask the HTTP provider to bypass all proxies.
 * SSH forwarding/authentication belongs to the host. No public peers/discovery. */
export const pinnedLocalTransport = mesh_pinned_transport as (
  options: PinnedLocalOptions,
  transport: Transport
) => Transport | undefined;

export interface PinnedBinaryTransport {
  start: (request: ExecuteBinaryRequest) => Result;
  poll: (id: number) => BinaryExecuteResult;
  cancel: (id: number) => Result;
}
/** Executes one bounded binary request after a fresh credential-free policy
 * probe. Inject the shared HTTP executeBinary; it receives localOnly:true. */
export const pinnedLocalBinaryTransport = mesh_pinned_binary_transport as (
  options: PinnedLocalOptions,
  transport: Transport,
  execute: (request: ExecuteBinaryRequest) => BinaryExecuteResult
) => PinnedBinaryTransport | undefined;
