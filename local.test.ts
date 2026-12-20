import { print } from "ziran";
import {
  localNodePolicy,
  pinnedLocalTransport,
  pinnedLocalBinaryTransport
} from "./local";
import type { Request, Result } from "../http/text";

function check(value: boolean, message: string): void {
  if (!value) {
    throw new Error(message);
  }
}

const pin = "c".repeat(64),
  origin = "http://127.0.0.1:8899";
const scopes = ["photos", "entity"];
const node = (peers: unknown[]) => JSON.stringify({ node_id: pin, known_nodes: peers });

export function main(): void {
  check(localNodePolicy(node([]), pin, scopes), "empty local node");
  check(!localNodePolicy(node([]), "a".repeat(64), scopes), "identity pin");
  check(
    !localNodePolicy(
      '{"node_id":"' + pin + '","node_id":"' + pin + '","known_nodes":[]}',
      pin,
      scopes
    ),
    "duplicate fields"
  );
  check(!localNodePolicy(node([{ sync: null }]), pin, scopes), "unscoped peer");
  check(
    !localNodePolicy(
      node([{ sync: { direction: "push", apps: ["entity"] } }]),
      pin,
      scopes
    ),
    "outward entity"
  );
  check(
    !localNodePolicy(
      node([{ sync: { direction: "bidirectional", apps: [] } }]),
      pin,
      scopes
    ),
    "outward wildcard"
  );
  check(
    localNodePolicy(
      node([{ sync: { direction: "push", apps: ["unrelated"] } }]),
      pin,
      scopes
    ),
    "unrelated app"
  );
  check(
    localNodePolicy(
      node([{ sync: { direction: "pull", apps: ["photos"] } }]),
      pin,
      scopes
    ),
    "released pull contract"
  );
  check(
    !localNodePolicy(
      '{"node_id":"' +
        pin +
        '","known_nodes":[{"sync":{"direction":"none","direction":"push","apps":["photos"]}}]}',
      pin,
      scopes
    ),
    "nested duplicates"
  );
  check(!localNodePolicy("null", pin, scopes), "null policy");
  let live = true,
    calls: Request[] = [],
    cancelled = 0;
  let response = node([]);
  const transport = {
    start: (request: Request): Result => {
      calls.push(request);
      return request.url === origin + "/api/v1/node"
        ? { state: "done", status: 200, body: response, headers: [], etag: "" }
        : {
            state: "done",
            status: 200,
            body: "synthetic result",
            headers: [],
            etag: ""
          };
    },
    poll: (_id: number): Result => ({ state: "pending" }),
    cancel: (_id: number): Result => {
      cancelled++;
      return { state: "cancelled" };
    }
  };
  const local = pinnedLocalTransport(
    { origin, nodeId: pin, blockedApps: scopes, current: () => live },
    transport
  );
  check(local !== undefined, "local transport creation");
  if (local === undefined) {
    return;
  }
  const request: Request = {
    url: origin + "/api/v1/challenge/test",
    method: "GET",
    headers: [],
    body: "",
    maxBytes: 4096,
    timeout: 1000
  };
  let result = local.start(request);
  check(result.state === "started", "private request started");
  if (result.state !== "started") {
    return;
  }
  const id = result.id;
  check(
    calls.length === 1 && calls[0].url === origin + "/api/v1/node",
    "probe before any auth"
  );
  check(
    calls[0].localOnly === true && calls[0].headers.length === 0,
    "local probe no credentials/proxy"
  );
  local.poll(id);
  check(calls.length === 2 && calls[1].localOnly === true, "actual request local only");
  result = local.poll(id);
  check(result.state === "done", "request completion");
  check(
    local.start({ ...request, url: "https://example.invalid/api/v1/challenge" })
      .state === "error",
    "external blocked before I/O"
  );
  response = node([{ sync: { direction: "push", apps: ["photos"] } }]);
  result = local.start(request);
  if (result.state !== "started") {
    throw new Error("second request");
  }
  check(local.poll(result.id).state === "error", "policy rechecked for every request");
  check(calls.length === 3, "outward node gets no application request");
  response = node([]);
  result = local.start(request);
  if (result.state !== "started") {
    throw new Error("third request");
  }
  live = false;
  check(local.poll(result.id).state === "error", "scope revoked during probe");
  check(calls.length === 4, "revoked scope gets no auth request");
  check(
    pinnedLocalTransport(
      {
        origin: "https://example.invalid",
        nodeId: pin,
        blockedApps: scopes,
        current: () => true
      },
      transport
    ) === undefined,
    "public origin rejected"
  );
  live = true;
  let binaryCalls = 0;
  const binary = pinnedLocalBinaryTransport(
    { origin, nodeId: pin, blockedApps: scopes, current: () => live },
    transport,
    (request) => {
      check(request.localOnly === true, "binary no proxy");
      binaryCalls++;
      return { state: "done", status: 200, bytes: [42], headers: [] };
    }
  );
  if (binary === undefined) {
    throw new Error("binary transport");
  }
  const binaryRequest = { ...request, method: "PUT" as const, body: [42] };
  result = binary.start(binaryRequest);
  if (result.state !== "started") {
    throw new Error("binary started");
  }
  check(binaryCalls === 0, "binary policy checked before any bytes");
  binary.poll(result.id);
  const binaryResult = binary.poll(result.id);
  check(
    binaryResult.state === "done" && binaryResult.bytes[0] === 42 && binaryCalls === 1,
    "binary result"
  );
  response = node([{ sync: { direction: "push", apps: ["entity"] } }]);
  result = binary.start(binaryRequest);
  if (result.state !== "started") {
    throw new Error("binary recheck started");
  }
  check(
    binary.poll(result.id).state === "error" && binaryCalls === 1,
    "outward policy stops binary wire"
  );
  let wireCancelled = 0;
  const pending = pinnedLocalTransport(
    { origin, nodeId: pin, blockedApps: scopes, current: () => live },
    {
      start: (_request: Request): Result => ({ state: "started", id: 91 }),
      poll: (_id: number): Result => ({ state: "pending" }),
      cancel: (id: number): Result => {
        check(id === 91, "cancel underlying ticket");
        wireCancelled++;
        return { state: "cancelled" };
      }
    }
  );
  if (pending === undefined) {
    throw new Error("pending transport");
  }
  live = false;
  check(pending.start(request).state === "error", "consent off before start");
  live = true;
  result = pending.start(request);
  if (result.state !== "started") {
    throw new Error("pending started");
  }
  check(pending.poll(result.id).state === "pending", "underlying pending");
  live = false;
  check(
    pending.poll(result.id).state === "error" && wireCancelled === 1,
    "consent revoked cancels underlying probe"
  );
  check(pending.poll(result.id).state === "error", "released ticket stays unavailable");
  print("Mesh pinned local policy and transport passed");
}
