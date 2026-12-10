// Signed app releases, format "daochi-zib-release-v2". A release names an
// app, its sequence and version, the runtime and host APIs it needs, the
// artifacts that deliver it and the packages it depends on, all signed with
// Ed25519 by the key the publisher registered for the app. The wire values
// mirror the mesh client used by Entity and Habits
// (git.waozi.xyz/ziranlang/mesh-client 490dd30: release.zi). Legacy
// daochi-* protocol constants below are released bytes; keep them unchanged.
//
// parseRelease checks the release's shape and signature; the caller checks
// its own policy: the app it expects, a runtime and API range it supports,
// and which dependencies it accepts. The signature check is a callback, so
// applications keep their own Ed25519 implementation.
import { native } from "ziran";

export const RELEASE_ARTIFACTS = 2;
export const RELEASE_DEPENDENCIES = 16;
export const RELEASE_JSON_LIMIT = 65536;

export interface ReleaseArtifact {
  variant: string;
  sha256: string;
  size: number;
}

export interface ReleaseDependency {
  appId: string;
  version: string;
  sha256: string;
  size: number;
}

export interface MeshRelease {
  appId: string;
  sequence: number;
  version: string;
  runtime: string;
  hostApi: number;
  moduleApi: number;
  dataSchema: number;
  keyId: string;
  // The first artifact is "module", an optional second "standalone".
  artifacts: ReleaseArtifact[];
  // Sorted by app id, each at most once.
  dependencies: ReleaseDependency[];
  valid: boolean;
}
// True when signature (64 bytes) signs message under public_key (32 bytes).
export type ReleaseVerify = (
  signature: number[],
  publicKey: number[],
  message: number[]
) => boolean;

export const versionValid: (version: string) => boolean = native(
  "mesh.releaseVersionValid"
);

export const identifierValid: (value: string) => boolean = native(
  "mesh.releaseIdentifierValid"
);

export const hashValid: (hash: string) => boolean = native("mesh.releaseHashValid");

export const compare: (left: string, right: string) => number =
  native("mesh.releaseCompare");

export const sha256Matches: (bytes: string, hash: string) => boolean = native(
  "mesh.releaseSha256Matches"
);

export const parseRelease: (
  json: string,
  publicHex: string,
  maximumSize: number,
  verify: ReleaseVerify
) => MeshRelease = native("mesh.parseRelease");
