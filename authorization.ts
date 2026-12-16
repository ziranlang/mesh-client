// Owner-signed authorization grants, rendezvous claiming and owner-authorized
// request headers, ported from the released Mesh client
// (git.waozi.xyz/ziranlang/mesh-client 490dd30: authorization.zi,
// authorization_owner.zi). Legacy daochi-* protocol constants below are
// released bytes; keep them unchanged. Importing this module binds no host:
// the account signer, device signer, random source and ML-DSA-44 verifier are
// injected. The original GrantStorage/ViewGrant pair collapses into one
// parser that keeps the original per-field limits.
import { native } from "ziran";
import { sha256 } from "../crypto/sha256";
import type { Verified } from "../mldsa44/keys";
import type { Signer } from "./auth";
import type { BoundSession, Transport } from "./login";
import type { AuthCode } from "./auth";
import type { Device } from "./records";
import type { Session } from "./session";

export interface GrantScope {
  collection: string;
  visibility: string;
  read: boolean;
  write: boolean;
  key_id: string;
  key_envelope: string;
}

export interface Grant {
  version: number;
  account_id: string;
  grant_id: string;
  request_id: string;
  app_id: string;
  client_id: string;
  node_id: string;
  audience: string;
  signing_key: string;
  encryption_key: string;
  issued_at: number;
  not_before: number;
  expires_at: number;
  nonce: string;
  bot_id: number;
  telegram_id: number;
  telegram_stars: boolean;
  scopes: GrantScope[];
  signature: string;
}

export interface RequestedScope {
  collection: string;
  read: boolean;
  write: boolean;
}

export interface SessionChallenge {
  grant_id: string;
  challenge: string;
  node_id: string;
  audience: string;
  expires_at: number;
}

export interface DelegateSession {
  session_id: string;
  grant_id: string;
  challenge: string;
  expires_at: number;
}

export interface OwnerRendezvous {
  request_id: string;
  grant_id: string;
  account_id: string;
  app_id: string;
  node_id: string;
  audience: string;
  expires_at: number;
  bot_id: number;
  telegram_id: number;
  client_id: string;
  signing_key: string;
  encryption_key: string;
  challenge: string;
  status: string;
  scopes: RequestedScope[];
}

export interface PublicRendezvous {
  request_id: string;
  grant_id: string;
  app_id: string;
  node_id: string;
  audience: string;
  expires_at: number;
  challenge: string;
  status: string;
}
// transaction.zi SyncTransaction; records.ts shares its wire format and the
// validity check lives here for the owner header.
export interface SyncTransaction {
  account_id: string;
  app_id: string;
  device_key_id: string;
  tx_id: string;
  nonce: string;
  body_sha256_hex: string;
  expires_at: number;
}
// The original ML-DSA-44 provider contract (modules/mldsa44/keys.ts verify).
export type GrantVerifier = (
  publicKey: string,
  message: string,
  signature: string
) => Verified;

// Lowercase hex only, exactly like the original LowerHex.
export const lowerHex: (value: string, size: number) => boolean =
  native("mesh.lowerHex");

export const identifier: (value: string, minimum: number, maximum: number) => boolean =
  native("mesh.identifier");

export function namespace(value: string): boolean {
  return identifier(value, 1, 64);
}
// Approved collection keys only; account.* and private.inbe.v1.* stay
// reserved exactly like the released checker.
export const collection: (value: string) => boolean = native("mesh.collection");

// The original WholeJson: one complete value with optional trailing space.
export const wholeJson: (json: string) => boolean = native("mesh.wholeJson");

// The original GrantValid: one invalid field rejects the whole grant, scopes
// stay strictly ordered and every limit matches the released checker.
export const grantValid: (grant: Grant, now: number) => boolean =
  native("mesh.grantValid");

// The original BuildGrantMessage: the exact bytes the owner ML-DSA-44 key
// signs. Every scope carries the sha256 of its key envelope; telegram stars
// purchases append one final line.
export const buildGrantMessage: (grant: Grant) => string | undefined = native(
  "mesh.buildGrantMessage"
);

// The original BuildGrantBody: the approved grant JSON exactly as released,
// field order and comma placement included.
export const buildGrantBody: (grant: Grant) => string | undefined =
  native("mesh.buildGrantBody");

// The original ReadGrantAt with the storage limits of GrantStorage; the
// separate GrantStorage/ViewGrant pair collapses into one parser. The first
// eighteen members are required, telegram_stars is optional and defaults off.
export const readGrantAt: (json: string, at: number) => Grant | undefined =
  native("mesh.readGrantAt");

// The original VerifyGrantSignature: the account_id must be the sha256 of the
// decoded owner key and the injected ML-DSA-44 verifier decides the rest.
export const verifyGrantSignature: (
  grant: Grant,
  owner_public_key: string,
  now: number,
  verify: GrantVerifier
) => boolean = native("mesh.verifyGrantSignature");

// The original BuildAuthorizationRequest: sorted scopes, at least one.
export const buildAuthorizationRequest: (
  app_id: string,
  telegram: boolean,
  scopes: RequestedScope[]
) => string | undefined = native("mesh.buildAuthorizationRequest");

// The original BuildIDBody.
export const buildIdBody: (
  name: string,
  id: string,
  app_id: string
) => string | undefined = native("mesh.buildIdBody");

// The original HashText: sha256 over the exact bytes of the value.
export const hashText: (value: string) => string = sha256;

// The original ReadChallenge.
export const readChallenge: (json: string) => SessionChallenge | undefined =
  native("mesh.readChallenge");

// The original ReadCredentialAt.
export const readCredentialAt: (
  json: string,
  at: number
) => DelegateSession | undefined = native("mesh.readCredentialAt");

// The original ReadOwnerRendezvous: pending owner data with one to sixteen
// read/write scopes; the grant_id stays unvalidated like the released reader.
export const readOwnerRendezvous: (json: string) => OwnerRendezvous | undefined =
  native("mesh.readOwnerRendezvous");

// The original BuildClaimMessage: init_digest may be empty, leaving one blank
// final line, exactly like the released bytes.
export const buildClaimMessage: (
  pending: PublicRendezvous,
  client_id: string,
  signing_key: string,
  encryption_key: string,
  init_digest: string
) => string | undefined = native("mesh.buildClaimMessage");

// The original BuildClaimBody: raw init data stays untouched up to 16 KiB.
export const buildClaimBody: (
  request_id: string,
  client_id: string,
  signing_key: string,
  encryption_key: string,
  raw_init_data: string,
  proof: string
) => string | undefined = native("mesh.buildClaimBody");

// The original ReadPublicRendezvous: grant_id is empty or 32 hex digits.
export const readPublicRendezvous: (json: string) => PublicRendezvous | undefined =
  native("mesh.readPublicRendezvous");

// The four released owner-authorization routes and signed purchase intents at
// /api/v1/tokens/purchases/<provider>/intents. Provider is 1..32 lowercase ASCII
// letters, digits or hyphens; queries, encoding and trailing paths are rejected.
export const ownerAuthorizationRoute: (path: string) => boolean = native(
  "mesh.ownerAuthorizationRoute"
);

// The original TransactionValid over the transaction.zi wire fields.
export const transactionValid: (transaction: SyncTransaction) => boolean = native(
  "mesh.transactionValid"
);

// The original BuildOwnerMessage: protocol v6 owner transaction bytes.
export const buildOwnerMessage: (
  transaction: SyncTransaction,
  path: string
) => string | undefined = native("mesh.buildOwnerMessage");

// The original BuildOwnerHeader: the X-Mesh-Tx header JSON.
export const buildOwnerHeader: (
  transaction: SyncTransaction,
  path: string,
  account_signature: string,
  device_signature: string
) => string | undefined = native("mesh.buildOwnerHeader");

// The original ServerNow: the login clock pair applies within one day.
export const serverNow: (session: Session, now: number) => number =
  native("mesh.serverNow");

export interface OwnerHeaderOptions {
  session: Session;
  accountId: string;
  appId: string;
  device: Device;
  sign: Signer;
  now: number;
  random: () => string | undefined;
  path: string;
  body: string;
}
// The original AuthResult codes for the owner header preparation.
export type PreparedOwnerHeader =
  | { ok: true; transaction: SyncTransaction; header: string }
  | { ok: false; code: 3 | 5 };
// The original PrepareOwnerAuthorizationHeader: one tx id, one nonce, the body
// hash, the server clock, both signatures and the released header JSON.
export const prepareOwnerAuthorizationHeader: (
  options: OwnerHeaderOptions
) => PreparedOwnerHeader = native("mesh.prepareOwnerAuthorizationHeader");
// The original PrepareGrantApproval: the immutable grant is signed once.
export type PreparedGrantApproval =
  { ok: true; body: string } | { ok: false; code: 3 | 5 };

export const prepareGrantApproval: (
  accountId: string,
  appId: string,
  sign: Signer,
  grant: Grant
) => PreparedGrantApproval = native("mesh.prepareGrantApproval");

export interface OwnerAuthorizationOptions {
  origin: string;
  account: { accountId: string; clientId: string };
  appId: string;
  session: BoundSession;
  device: Device;
  sign: Signer;
  now: () => number;
  random: () => string | undefined;
  path: string;
  body: string;
  // Caller reply capacity for the owner reply (the original output buffer);
  // whole bytes from 1 to replyMax, defaulting to replyMax.
  maxBytes?: number;
}

export type OwnerAuthorizationResult =
  | { state: "pending"; stage: "registration" | "request" }
  | {
      state: "ready";
      scope: { origin: string; accountId: string; appId: string };
      status: number;
      body: string;
    }
  | { state: "cancelled" }
  | { state: "error"; code: AuthCode; transport: string };

export interface OwnerAuthorizationOperation {
  poll: () => OwnerAuthorizationResult;
  cancel: () => OwnerAuthorizationResult;
}

// One explicit owner-authorized request, ported from the original
// OwnerAuthorizationRequest: the device registers first on every call, then
// the signed owner header travels as X-Mesh-Tx over the bearer session.
export const startOwnerAuthorization: (
  options: OwnerAuthorizationOptions,
  transport: Transport
) => OwnerAuthorizationOperation = native("mesh.startOwnerAuthorization");
