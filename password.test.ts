// Offline, synthetic wire fixtures for the password credential client and the
// unchanged login, logout and 2FA bytes. No keys, accounts or services.
// Run: ziran run modules/mesh/password.test.ts
import { print } from "ziran";
import { loginBody, prepareLogin, normalizeTwoFactorCode } from "./auth";
import { startLogin } from "./login";
import type { Transport } from "./login";
import {
  passwordName,
  passwordProof,
  passwordText,
  startLogout,
  startNodeCapabilities,
  startPasswordChange,
  startPasswordEnroll,
  startPasswordVerify
} from "./password";
import type { PasswordDerivation } from "./password";
import type { Request, Result } from "../http/text";
import { start as argonStart, poll as argonPoll, cancel as argonCancel } from "../argon2id/derive";

function check(value: boolean, message: string): void {
  if (!value) {
    throw new Error(message);
  }
}

function same(actual: unknown, expected: unknown, message: string): void {
  const a = JSON.stringify(actual),
    b = JSON.stringify(expected);
  if (a !== b) {
    throw new Error(message + ": " + a + " !== " + b);
  }
}

const origin = "https://api.example.test";
const account = "a".repeat(64);
const publicKey = "b".repeat(2624);
const privateKey = "c".repeat(5120);
const signature = "d".repeat(4840);
const nonce = "e".repeat(64);
const client = "client-0001";
const identity = { accountId: account, publicKey, clientId: client, restore: false };
const keys = { accountId: account, publicKey, privateKey };
const signed: string[] = [];
const provider = {
  generate: () => ({ ok: false as const, error: "unused" }),
  publicKey: () => ({ ok: true as const, publicKey }),
  sign: (key: string, message: string) => {
    check(key === privateKey, "signer key");
    signed.push(message);
    return { ok: true as const, signature };
  },
  verify: () => ({ ok: true as const, valid: true })
};

interface Exchange {
  request: Request;
  status: number;
  body: string;
}

// Each started request is answered by the next scripted reply.
function scripted(replies: { status: number; body: string }[]) {
  const seen: Exchange[] = [];
  let next = 0;
  const transport: Transport = {
    start: (request: Request): Result => {
      const reply = replies[next++];
      seen.push({ request, status: reply.status, body: reply.body });
      return { state: "started", id: seen.length };
    },
    poll: (id: number): Result => ({
      state: "done",
      status: seen[id - 1].status,
      body: seen[id - 1].body
    }) as Result,
    cancel: (): Result => ({ state: "cancelled" }) as Result
  };
  return { transport, seen };
}

const derivedInputs: { password: number[]; salt: number[] }[] = [];
const derivation: PasswordDerivation = {
  start: (password, salt, options) => {
    same(options, { memoryKiB: 65536, passes: 3, lanes: 1, length: 32 }, "argon2");
    derivedInputs.push({ password: password.slice(), salt: salt.slice() });
    return { state: "started", id: derivedInputs.length };
  },
  // A stand-in derivation: the first password byte repeated 32 times.
  poll: (id) => {
    const bytes: number[] = [];
    for (let i = 0; i < 32; i++) {
      bytes.push(derivedInputs[id - 1].password[0]);
    }
    return { state: "done", bytes };
  },
  cancel: () => undefined
};

function finish<T>(operation: { poll: () => T }): T {
  for (let i = 0; i < 100; i++) {
    const result = operation.poll() as { state: string };
    if (result.state !== "pending") {
      return result as T;
    }
  }
  throw new Error("operation did not finish");
}

function header(request: Request, name: string): string | undefined {
  const headers = request.headers as { name: string; value: string }[];
  for (let i = 0; i < headers.length; i++) {
    if (headers[i].name === name) {
      return headers[i].value;
    }
  }
  return undefined;
}

const sessionReply =
  '{"status":"ok","auth_token":"token-1","expires_in_seconds":3600,' +
  '"server_time":100,"account_alias":"mira","profile_icon":2}';

function frozenLogin(): void {
  // The current login bodies, byte for byte.
  same(
    loginBody(identity),
    '{"user_id_hash":"' + account + '","client_id":"' + client + '","public_key":"' +
      publicKey + '"}',
    "login body"
  );
  same(
    loginBody({ ...identity, restore: true }, "123456"),
    '{"user_id_hash":"' + account + '","client_id":"' + client + '","public_key":"' +
      publicKey + '","restore":true,"two_factor_code":"123456"}',
    "restore login body"
  );
  const challenge = '{"user_id_hash":"' + account + '","nonce":"' + nonce + '"}';
  signed.length = 0;
  const sign = (message: string) => provider.sign(privateKey, message).signature;
  const prepared = prepareLogin(identity, challenge, sign, "123456");
  check(prepared.ok, "prepared login");
  if (prepared.ok) {
    same(
      prepared.body,
      '{"user_id_hash":"' + account + '","client_id":"' + client + '","public_key":"' +
        publicKey + '"}',
      "header 2FA keeps the body"
    );
    same(
      (prepared.headers as { name: string; value: string }[]).map(
        (h) => h.name + ": " + (h.value.length > 80 ? h.value.length : h.value)
      ),
      [
        "Accept: application/json",
        "Content-Type: application/json",
        "X-Mesh-User: " + account,
        "X-Mesh-Signature: 4840",
        "X-Mesh-2FA: 123456"
      ],
      "login headers"
    );
  }
  check(signed[0].startsWith("mesh-sync-v1\nPOST\n/api/v1/sync/login\n"), "domain");
  check(signed[0].endsWith("\n" + nonce + "\n"), "signed nonce");
  const withGrant = prepareLogin(identity, challenge, sign, "", false, "g".repeat(43));
  check(withGrant.ok, "grant login");
  if (withGrant.ok) {
    same(
      withGrant.body,
      '{"user_id_hash":"' + account + '","client_id":"' + client + '","public_key":"' +
        publicKey + '","password_grant":"' + "g".repeat(43) + '"}',
      "grant login body"
    );
  }
  check(!prepareLogin(identity, challenge, sign, "", false, "bad grant!").ok, "grant");
  same(normalizeTwoFactorCode(" 123-456 "), "123456", "2FA digits");
  same(normalizeTwoFactorCode("ABCDEF0123456789"), "ABCDEF0123456789", "recovery");
  same(normalizeTwoFactorCode("12345"), "", "short 2FA");
}

function grantLogin(): void {
  const { transport, seen } = scripted([
    { status: 200, body: '{"user_id_hash":"' + account + '","nonce":"' + nonce + '"}' },
    { status: 200, body: sessionReply }
  ]);
  const login = startLogin(
    {
      origin,
      identity,
      sign: (message: string) => provider.sign(privateKey, message).signature,
      now: () => 50,
      passwordGrant: "g".repeat(43)
    },
    transport
  );
  const result = finish(login);
  check(result.state === "ready", "grant login ready");
  same(seen[0].request.url, origin + "/api/v1/sync/challenge?user_id=" + account, "url");
  check((seen[1].request.body as string).indexOf('"password_grant":"') > 0, "grant");
}

function names(): void {
  same(passwordName("  @Mira_1 "), "mira_1", "alias normalization");
  same(passwordName(account.toUpperCase()), account, "public ID");
  same(passwordName("mi"), undefined, "short alias");
  same(passwordName("mira!"), undefined, "alias characters");
  same(passwordName("mïra"), undefined, "non-ASCII alias");
  check(passwordText("a"), "one byte");
  check(passwordText(" spaced 🌱 "), "spaces and Unicode");
  check(passwordText("x".repeat(1024)), "1 KiB");
  check(!passwordText("x".repeat(1025)), "over 1 KiB");
  check(!passwordText("é".repeat(513)), "UTF-8 bytes count");
  check(!passwordText(""), "empty");
  check(!passwordText("\ud800"), "lone surrogate");
  const derived: number[] = [];
  for (let i = 0; i < 32; i++) {
    derived.push(i);
  }
  // SHA-256("mesh-account-password-v1\n" || 00 01 .. 1f), independently computed.
  same(
    passwordProof(derived),
    "3b3bced584170fd05f99afb254bca5ae831c40a7fcd737d60e4dfa388efdbbb9",
    "proof vector"
  );
  same(passwordProof([1, 2, 3]), undefined, "proof length");
}

function verify(): void {
  derivedInputs.length = 0;
  const salt = "0f".repeat(16);
  const { transport, seen } = scripted([
    { status: 200, body: '{"salt":"' + salt + '"}' },
    {
      status: 200,
      body:
        '{"account_id":"' + account + '","alias":"mira","grant":"' + "G".repeat(43) +
        '","expires_at":400}'
    }
  ]);
  const result = finish(
    startPasswordVerify(
      { origin, name: " @Mira ", password: " pass ", clientId: client, derivation },
      transport
    )
  );
  same(
    result,
    { state: "ready", accountId: account, alias: "mira", grant: "G".repeat(43), expiresAt: 400 },
    "grant"
  );
  same(seen[0].request.url, origin + "/api/v1/account/password/salt", "salt url");
  same(seen[0].request.body, '{"name":"mira"}', "salt body");
  same(derivedInputs[0].password, [32, 112, 97, 115, 115, 32], "exact password bytes");
  same(derivedInputs[0].salt.length, 16, "salt bytes");
  const proof = passwordProof(new Array(32).fill(32)) ?? "";
  same(
    seen[1].request.body,
    '{"name":"mira","proof":"' + proof + '","client_id":"' + client + '","origin":"' +
      origin + '"}',
    "verify body"
  );
  const wrong = scripted([
    { status: 200, body: '{"salt":"' + salt + '"}' },
    { status: 401, body: '{"error":"invalid password"}' }
  ]);
  same(
    finish(
      startPasswordVerify(
        { origin, name: "mira", password: "x", clientId: client, derivation },
        wrong.transport
      )
    ),
    { state: "error", error: "password" },
    "wrong password"
  );
  const old = scripted([{ status: 405, body: "Method Not Allowed" }]);
  same(
    finish(
      startPasswordVerify(
        { origin, name: "mira", password: "x", clientId: client, derivation },
        old.transport
      )
    ),
    { state: "error", error: "unavailable" },
    "old node"
  );
  const limited = scripted([{ status: 429, body: '{"error":"rate limit exceeded"}' }]);
  same(
    finish(
      startPasswordVerify(
        { origin, name: "mira", password: "x", clientId: client, derivation },
        limited.transport
      )
    ),
    { state: "error", error: "rate-limit" },
    "throttled"
  );
  const foreign = scripted([
    { status: 200, body: '{"salt":"' + salt + '"}' },
    {
      status: 200,
      body: '{"account_id":"' + "f".repeat(64) + '","alias":"","grant":"' + "G".repeat(43) +
        '","expires_at":400}'
    }
  ]);
  same(
    finish(
      startPasswordVerify(
        { origin, name: account, password: "x", clientId: client, derivation },
        foreign.transport
      )
    ),
    { state: "error", error: "protocol" },
    "grant for another account"
  );
}

function enroll(): void {
  derivedInputs.length = 0;
  signed.length = 0;
  const salt = "1a".repeat(16),
    operationId = "2b".repeat(16);
  const { transport, seen } = scripted([
    { status: 200, body: '{"user_id_hash":"' + account + '","nonce":"' + nonce + '"}' },
    { status: 200, body: sessionReply.replace('{"status":"ok"', '{"status":"ok","account_id":"' + account + '"') }
  ]);
  const result = finish(
    startPasswordEnroll(
      {
        origin,
        keys,
        provider,
        clientId: client,
        operationId,
        derivation,
        now: () => 50,
        username: "Mira",
        salt,
        password: "pw",
        twoFactor: "123456"
      },
      transport
    )
  );
  check(result.state === "ready", "enrolled");
  if (result.state === "ready") {
    same(result.session.accountId, account, "session account");
    same(result.session.value.alias, "mira", "session alias");
  }
  const proof = passwordProof(new Array(32).fill(112)) ?? "";
  const body =
    '{"user_id_hash":"' + account + '","public_key":"' + publicKey + '","client_id":"' +
    client + '","operation_id":"' + operationId + '","username":"mira","salt":"' + salt +
    '","proof":"' + proof + '"}';
  same(seen[1].request.url, origin + "/api/v1/account/password", "enroll url");
  same(seen[1].request.body, body, "enroll body");
  same(header(seen[1].request, "X-Mesh-2FA"), "123456", "enroll 2FA header");
  same(header(seen[1].request, "X-Mesh-User"), account, "enroll user");
  check(signed[0].startsWith("mesh-sync-v1\nPOST\n/api/v1/account/password\n"), "path");
  const taken = scripted([
    { status: 200, body: '{"nonce":"' + nonce + '"}' },
    { status: 409, body: '{"error":"username taken"}' }
  ]);
  same(
    finish(
      startPasswordEnroll(
        {
          origin, keys, provider, clientId: client, operationId, derivation,
          now: () => 50, username: "mira", salt, password: "pw"
        },
        taken.transport
      )
    ),
    { state: "error", error: "username-taken" },
    "collision"
  );
  const factor = scripted([
    { status: 200, body: '{"nonce":"' + nonce + '"}' },
    { status: 401, body: '{"error":"2fa_required"}' }
  ]);
  same(
    finish(
      startPasswordEnroll(
        {
          origin, keys, provider, clientId: client, operationId, derivation,
          now: () => 50, username: "", salt, password: "pw"
        },
        factor.transport
      )
    ),
    { state: "error", error: "two-factor" },
    "2FA required"
  );
}

function change(): void {
  derivedInputs.length = 0;
  const salt = "3c".repeat(16),
    newSalt = "4d".repeat(16),
    operationId = "5e".repeat(16);
  const { transport, seen } = scripted([
    { status: 200, body: '{"salt":"' + salt + '"}' },
    { status: 200, body: '{"nonce":"' + nonce + '"}' },
    { status: 200, body: '{"status":"ok"}' }
  ]);
  same(
    finish(
      startPasswordChange(
        {
          origin, keys, provider, clientId: client, operationId, derivation,
          now: () => 50, password: "old", newPassword: "new", newSalt
        },
        transport
      )
    ),
    { state: "changed" },
    "changed"
  );
  same(seen[0].request.body, '{"name":"' + account + '"}', "current salt by ID");
  const proof = passwordProof(new Array(32).fill(111)) ?? "",
    next = passwordProof(new Array(32).fill(110)) ?? "";
  same(
    seen[2].request.body,
    '{"user_id_hash":"' + account + '","client_id":"' + client + '","operation_id":"' +
      operationId + '","proof":"' + proof + '","salt":"' + newSalt + '","new_proof":"' +
      next + '"}',
    "change body"
  );
}

function logout(): void {
  const session = {
    origin,
    accountId: account,
    clientId: client,
    value: {
      token: "token-1", alias: "", aliasKnown: false, picture: 0, pictureKnown: false,
      expiresIn: 3600, serverTime: 0, loginTime: 0, expiresAt: 3570
    }
  };
  const { transport, seen } = scripted([{ status: 200, body: '{"status":"ok"}' }]);
  same(finish(startLogout({ origin, session }, transport)), { state: "done" }, "logout");
  same(seen[0].request.url, origin + "/api/v1/sync/logout", "logout url");
  same(seen[0].request.method, "POST", "logout method");
  same(seen[0].request.body, "", "logout body");
  same(header(seen[0].request, "Authorization"), "Bearer token-1", "bearer");
  same(header(seen[0].request, "X-Mesh-User"), account, "logout user");
  const expired = scripted([{ status: 401, body: '{"error":"invalid bearer token"}' }]);
  same(finish(startLogout({ origin, session }, expired.transport)), { state: "done" }, "expired");
  same(
    finish(startLogout({ origin: "https://other.example.test", session }, expired.transport)),
    { state: "error", error: "origin" },
    "logout origin"
  );
}

function capability(): void {
  const listed = scripted([
    { status: 200, body: '{"status":"ok","capabilities":["sync","account-password-v1"]}' }
  ]);
  same(
    finish(startNodeCapabilities({ origin }, listed.transport)),
    { state: "ready", password: true },
    "capability listed"
  );
  same(listed.seen[0].request.url, origin + "/api/v1/node", "node url");
  const old = scripted([{ status: 200, body: '{"status":"ok","capabilities":["sync"]}' }]);
  same(
    finish(startNodeCapabilities({ origin }, old.transport)),
    { state: "ready", password: false },
    "capability missing"
  );
}

// The node's known-answer vector (mesh-server docs/account-passwords.md),
// derived here with the real Argon2id provider.
function knownAnswer(): void {
  const salt = "000102030405060708090a0b0c0d0e0f";
  const { transport, seen } = scripted([
    { status: 200, body: '{"salt":"' + salt + '"}' },
    { status: 401, body: '{"error":"invalid password"}' }
  ]);
  const operation = startPasswordVerify(
    {
      origin,
      name: "mira",
      password: "P\u00e4ssw\u00f6rd \ud83d\udd11 with spaces ",
      clientId: client,
      derivation: { start: argonStart, poll: argonPoll, cancel: argonCancel }
    },
    transport
  );
  let result = operation.poll() as { state: string };
  for (let i = 0; i < 100000000 && result.state === "pending"; i++) {
    result = operation.poll() as { state: string };
  }
  same(result, { state: "error", error: "password" }, "vector exchange");
  same(
    seen[1].request.body,
    '{"name":"mira","proof":"d6fb9277f1bdba2ea33652d6223781ad1d2693415788174e89a456e7f84a69fd","client_id":"' +
      client + '","origin":"' + origin + '"}',
    "known-answer proof"
  );
}

export function main(): void {
  knownAnswer();
  frozenLogin();
  grantLogin();
  names();
  verify();
  enroll();
  change();
  logout();
  capability();
  print("mesh password fixtures passed");
}
