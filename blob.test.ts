import { print } from "ziran";
import { startBlobAuthorization, startBlobReadAuthorization } from "./blob";
import { buildDeviceRevocationBody } from "./revocation";
import type { BlobAuthorizationOptions } from "./blob";
import type { Request, Result } from "../http/text";

function check(value: boolean, message: string): void {
  if (!value) {
    throw new Error(message);
  }
}

/** Structural protocol test: synthetic signers and in-process transport only.
 * No actual keys, cryptography, socket, account or service is used. */
export function main(): void {
  const accountId = "a".repeat(64),
    deviceId = "b".repeat(64),
    address = "c".repeat(64);
  const origin = "http://127.0.0.1:8899";
  let messages: string[] = [],
    requests: Request[] = [];
  const signer = (message: string) => {
    messages.push(message);
    return "d".repeat(4840);
  };
  const options: BlobAuthorizationOptions = {
    origin,
    account: { accountId, clientId: "photos-test" },
    appId: "photos",
    session: {
      origin,
      accountId,
      clientId: "photos-test",
      value: {
        token: "synthetic-session",
        alias: "",
        aliasKnown: false,
        picture: 0,
        pictureKnown: false,
        expiresIn: 3600,
        serverTime: 1000,
        loginTime: 1000,
        expiresAt: 4600
      }
    },
    device: { keyId: deviceId, publicKey: "e".repeat(2624), sign: signer },
    sign: signer,
    now: () => 1001,
    random: () => "f".repeat(64),
    path: "/api/v1/blobs/entity/" + address,
    method: "PUT",
    bodySha256: address
  };
  const transport = {
    start: (request: Request): Result => {
      requests.push(request);
      return { state: "started", id: 1 };
    },
    poll: (_id: number): Result => ({
      state: "done",
      status: 200,
      body: "{}",
      etag: "",
      headers: []
    }),
    cancel: (_id: number): Result => ({ state: "cancelled" })
  };
  for (const method of ["PUT", "HEAD", "GET"] as const) {
    messages = [];
    requests = [];
    const operation = startBlobAuthorization({ ...options, method }, transport);
    const result = operation.poll();
    check(result.state === "ready", "blob authorization ready " + method);
    if (result.state !== "ready") {
      return;
    }
    check(
      requests.length === 1 && requests[0].url.endsWith("/account/devices"),
      "only registration sent"
    );
    const tx = result.headers.find((header) => header.name === "X-Daochi-Tx");
    check(tx !== undefined, "canonical header");
    if (tx === undefined) {
      return;
    }
    const parsed = JSON.parse(tx.value);
    check(
      parsed.method === method && parsed.path === options.path,
      "exact method and route"
    );
    check(
      parsed.body_sha256 ===
        (method === "PUT"
          ? address
          : "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
      "exact binary body digest"
    );
    check(
      messages.some((message) =>
        message.includes(
          "\n" + method + "\n" + options.path + "\n" + parsed.body_sha256 + "\n"
        )
      ),
      "canonical signed transaction bytes"
    );
  }
  for (const [path, method, ready] of [
    [options.path + "/trash", "POST", true],
    [options.path + "/restore", "POST", true],
    [options.path, "POST", false],
    [options.path + "/trash", "GET", false],
    [options.path + "/other", "POST", false]
  ] as [string, "GET" | "POST", boolean][]) {
    const result = startBlobAuthorization(
      { ...options, path, method },
      transport
    ).poll();
    check((result.state === "ready") === ready, method + " " + path.slice(-12));
    if (result.state === "ready") {
      const tx = result.headers.find((header) => header.name === "X-Daochi-Tx");
      check(
        tx !== undefined &&
          JSON.parse(tx.value).body_sha256.startsWith("e3b0c44298fc1c14"),
        "empty body"
      );
    }
  }
  requests = [];
  check(
    startBlobAuthorization({ ...options, bodySha256: "invalid" }, transport).poll()
      .state === "error",
    "invalid digest fails"
  );
  check(requests.length === 0, "invalid request registers nothing");
  const legacy = startBlobReadAuthorization(
    { ...options, method: undefined } as unknown as BlobAuthorizationOptions,
    transport
  ).poll();
  check(legacy.state === "ready", "existing GET entry remains usable");
  messages = [];
  const revoked = buildDeviceRevocationBody(
    { accountId, appId: "photos", deviceId, nonce: address, expiresAt: 1301 },
    signer
  );
  check(revoked !== undefined, "device revocation body");
  if (revoked === undefined) {
    return;
  }
  const revoke = JSON.parse(revoked);
  check(
    revoke.app_id === "photos" &&
      revoke.device_key_id === deviceId &&
      revoke.nonce === address &&
      revoke.expires_at === 1301 &&
      revoke.signature === "d".repeat(4840),
    "server revocation fields"
  );
  check(
    messages[0] ===
      [
        "mesh-device-revocation-v1",
        accountId,
        "photos",
        deviceId,
        address,
        "1301",
        ""
      ].join("\n"),
    "existing server exact revocation message"
  );
  check(
    buildDeviceRevocationBody(
      { accountId, appId: "photos", deviceId, nonce: address, expiresAt: 1301.5 },
      signer
    ) === undefined,
    "noninteger expiry rejected"
  );
  print("Mesh canonical blob authorization passed");
}
