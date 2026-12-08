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
import { decodeHex } from "../bytes/hex";
import { sha256 } from "../crypto/sha256";
import { byteLength, decodeUtf8, encodeUtf8 } from "../text/utf8";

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

function space(text: string, at: number): number {
  let cursor = at;
  while (cursor >= 0 && cursor < text.length) {
    const code = text.charCodeAt(cursor);
    if (code !== 32 && code !== 9 && code !== 10 && code !== 13) {
      break;
    }
    cursor++;
  }
  return cursor;
}

function digitCode(code: number): boolean {
  return code >= 48 && code <= 57;
}

function hexCode(code: number): boolean {
  return digitCode(code) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
}

function readString(
  text: string,
  at: number
): { start: number; end: number; after: number; valid: boolean } {
  const invalid = { start: 0, end: 0, after: 0, valid: false };
  if (at < 0 || at >= text.length || text.charAt(at) !== '"') {
    return invalid;
  }
  const start = at + 1;
  let cursor = start;
  while (cursor < text.length) {
    const code = text.charCodeAt(cursor);
    if (code === 34) {
      return { start, end: cursor, after: cursor + 1, valid: true };
    }
    if (code < 32) {
      return invalid;
    }
    if (code === 92) {
      cursor++;
      if (cursor >= text.length) {
        return invalid;
      }
      const escaped = text.charCodeAt(cursor);
      if (escaped === 117) {
        for (let i = 0; i < 4; i++) {
          cursor++;
          if (cursor >= text.length || !hexCode(text.charCodeAt(cursor))) {
            return invalid;
          }
        }
      } else if (
        escaped !== 34 &&
        escaped !== 92 &&
        escaped !== 47 &&
        escaped !== 98 &&
        escaped !== 102 &&
        escaped !== 110 &&
        escaped !== 114 &&
        escaped !== 116
      ) {
        return invalid;
      }
    }
    cursor++;
  }
  return invalid;
}

function hexValue(code: number): number {
  if (code >= 48 && code <= 57) {
    return code - 48;
  }
  if (code >= 97 && code <= 102) {
    return code - 87;
  }
  if (code >= 65 && code <= 70) {
    return code - 55;
  }
  return -1;
}

function readHex4(text: string, at: number, end: number): number {
  if (at < 0 || at > end - 4) {
    return -1;
  }
  let value = 0;
  for (let i = 0; i < 4; i++) {
    const digit = hexValue(text.charCodeAt(at + i));
    if (digit < 0) {
      return -1;
    }
    value = value * 16 + digit;
  }
  return value;
}

function matchLiteral(text: string, at: number, literal: string): boolean {
  if (at < 0 || literal.length > text.length - at) {
    return false;
  }
  for (let i = 0; i < literal.length; i++) {
    if (text.charCodeAt(at + i) !== literal.charCodeAt(i)) {
      return false;
    }
  }
  return true;
}

function valueEnd(text: string, at: number, depth: number): number {
  const cursor = space(text, at);
  if (depth > 64 || cursor < 0 || cursor >= text.length) {
    return -1;
  }
  const code = text.charCodeAt(cursor);
  if (code === 34) {
    const span = readString(text, cursor);
    return span.valid ? span.after : -1;
  }
  if (code === 123 || code === 91) {
    const close = code === 123 ? 125 : 93;
    let next = space(text, cursor + 1);
    if (next < text.length && text.charCodeAt(next) === close) {
      return next + 1;
    }
    while (next < text.length) {
      if (code === 123) {
        const key = readString(text, next);
        if (!key.valid) {
          return -1;
        }
        next = space(text, key.after);
        if (next >= text.length || text.charCodeAt(next) !== 58) {
          return -1;
        }
        next++;
      }
      next = valueEnd(text, next, depth + 1);
      if (next < 0) {
        return -1;
      }
      next = space(text, next);
      if (next >= text.length) {
        return -1;
      }
      if (text.charCodeAt(next) === close) {
        return next + 1;
      }
      if (text.charCodeAt(next) !== 44) {
        return -1;
      }
      next = space(text, next + 1);
    }
    return -1;
  }
  if (matchLiteral(text, cursor, "true")) {
    return cursor + 4;
  }
  if (matchLiteral(text, cursor, "false")) {
    return cursor + 5;
  }
  if (matchLiteral(text, cursor, "null")) {
    return cursor + 4;
  }
  const number = readNumber(text, cursor);
  return number.valid ? number.after : -1;
}

function spanEquals(
  text: string,
  start: number,
  end: number,
  expected: string
): boolean {
  if (end - start !== expected.length) {
    return false;
  }
  for (let i = 0; i < expected.length; i++) {
    if (text.charCodeAt(start + i) !== expected.charCodeAt(i)) {
      return false;
    }
  }
  return true;
}

function fieldAt(text: string, objectAt: number, name: string): number {
  let cursor = space(text, objectAt);
  if (cursor < 0 || cursor >= text.length || text.charAt(cursor) !== "{") {
    return -1;
  }
  cursor = space(text, cursor + 1);
  while (cursor < text.length && text.charAt(cursor) !== "}") {
    const key = readString(text, cursor);
    if (!key.valid) {
      return -1;
    }
    cursor = space(text, key.after);
    if (cursor >= text.length || text.charCodeAt(cursor) !== 58) {
      return -1;
    }
    cursor = space(text, cursor + 1);
    if (spanEquals(text, key.start, key.end, name)) {
      return cursor;
    }
    cursor = valueEnd(text, cursor, 0);
    if (cursor < 0) {
      return -1;
    }
    cursor = space(text, cursor);
    if (cursor >= text.length || text.charCodeAt(cursor) !== 44) {
      return -1;
    }
    cursor = space(text, cursor + 1);
  }
  return -1;
}

function readNumber(
  text: string,
  at: number
): { value: number; after: number; valid: boolean } {
  const bad = { value: 0, after: 0, valid: false };
  let cursor = at,
    value = 0;
  if (cursor < 0 || cursor >= text.length) {
    return bad;
  }
  let negative = false;
  if (text.charAt(cursor) === "-") {
    negative = true;
    cursor++;
    if (cursor >= text.length) {
      return bad;
    }
  }
  if (text.charAt(cursor) === "0") {
    cursor++;
    if (cursor < text.length && digitCode(text.charCodeAt(cursor))) {
      return bad;
    }
  } else {
    const code = text.charCodeAt(cursor);
    if (code < 49 || code > 57) {
      return bad;
    }
    while (cursor < text.length && digitCode(text.charCodeAt(cursor))) {
      value = value * 10 + (text.charCodeAt(cursor) - 48);
      cursor++;
    }
  }
  if (cursor < text.length && text.charAt(cursor) === ".") {
    cursor++;
    if (cursor >= text.length || !digitCode(text.charCodeAt(cursor))) {
      return bad;
    }
    let scale = 0.1;
    while (cursor < text.length && digitCode(text.charCodeAt(cursor))) {
      value = value + (text.charCodeAt(cursor) - 48) * scale;
      scale *= 0.1;
      cursor++;
    }
  }
  if (
    cursor < text.length &&
    (text.charAt(cursor) === "e" || text.charAt(cursor) === "E")
  ) {
    cursor++;
    let exponentNegative = false;
    if (
      cursor < text.length &&
      (text.charAt(cursor) === "-" || text.charAt(cursor) === "+")
    ) {
      exponentNegative = text.charAt(cursor) === "-";
      cursor++;
    }
    if (cursor >= text.length || !digitCode(text.charCodeAt(cursor))) {
      return bad;
    }
    let exponent = 0;
    while (cursor < text.length && digitCode(text.charCodeAt(cursor))) {
      if (exponent > 30) {
        return bad;
      }
      exponent = exponent * 10 + (text.charCodeAt(cursor) - 48);
      if (exponent > 308) {
        return bad;
      }
      cursor++;
    }
    while (exponent > 0) {
      value = exponentNegative ? value / 10 : value * 10;
      exponent--;
    }
  }
  if (value > 1.7976931348623157e308) {
    return bad;
  }
  if (negative) {
    value = -value;
  }
  return { value, after: cursor, valid: true };
}

function releaseNumber(json: string, at: number, key: string): number {
  const position = fieldAt(json, at, key);
  const number =
    position < 0 ? { value: 0, after: 0, valid: false } : readNumber(json, position);
  if (!number.valid || number.value < 0 || number.value > 2147483647) {
    return -1;
  }
  const entry = Math.trunc(number.value);
  if (entry !== number.value) {
    return -1;
  }
  return entry;
}
// Appends one codepoint as UTF-8 within the cap that also leaves room for a
// terminator, exactly like the original std writer.
function appendCodepoint(bytes: number[], codepoint: number, cap: number): boolean {
  let size = 1;
  if (codepoint >= 128) {
    size = 2;
  }
  if (codepoint >= 2048) {
    size = 3;
  }
  if (codepoint >= 65536) {
    size = 4;
  }
  if (bytes.length + size >= cap) {
    return false;
  }
  if (size === 1) {
    bytes.push(codepoint);
  } else if (size === 2) {
    bytes.push(192 + Math.floor(codepoint / 64), 128 + (codepoint % 64));
  } else if (size === 3) {
    bytes.push(
      224 + Math.floor(codepoint / 4096),
      128 + (Math.floor(codepoint / 64) % 64),
      128 + (codepoint % 64)
    );
  } else {
    bytes.push(
      240 + Math.floor(codepoint / 262144),
      128 + (Math.floor(codepoint / 4096) % 64),
      128 + (Math.floor(codepoint / 64) % 64),
      128 + (codepoint % 64)
    );
  }
  return true;
}
// The JSON string at `at` decoded to at most cap-1 UTF-8 bytes, including
// \uXXXX surrogate pairs; a lone surrogate becomes U+FFFD. Undefined when the
// value is not a string or does not fit.
function appendString(text: string, at: number, cap: number): number[] | undefined {
  if (cap < 1 || at < 0 || at >= text.length || text.charAt(at) !== '"') {
    return undefined;
  }
  const bytes: number[] = [],
    end = text.length;
  let cursor = at + 1;
  while (cursor < end) {
    const code = text.charCodeAt(cursor);
    if (code === 34) {
      return bytes;
    }
    if (code < 32) {
      return undefined;
    }
    if (code === 92) {
      if (cursor + 1 >= end) {
        return undefined;
      }
      const escaped = text.charCodeAt(cursor + 1);
      if (
        escaped !== 34 &&
        escaped !== 92 &&
        escaped !== 47 &&
        escaped !== 98 &&
        escaped !== 102 &&
        escaped !== 110 &&
        escaped !== 114 &&
        escaped !== 116 &&
        escaped !== 117
      ) {
        return undefined;
      }
      cursor += 2;
      let codepoint = escaped;
      if (escaped === 98) {
        codepoint = 8;
      } else if (escaped === 102) {
        codepoint = 12;
      } else if (escaped === 110) {
        codepoint = 10;
      } else if (escaped === 114) {
        codepoint = 13;
      } else if (escaped === 116) {
        codepoint = 9;
      } else if (escaped === 117) {
        codepoint = readHex4(text, cursor, end);
        if (codepoint < 0) {
          return undefined;
        }
        cursor += 4;
        if (
          codepoint >= 55296 &&
          codepoint <= 56319 &&
          cursor + 6 <= end &&
          text.charAt(cursor) === "\\" &&
          text.charCodeAt(cursor + 1) === 117
        ) {
          const low = readHex4(text, cursor + 2, end);
          if (low >= 56320 && low <= 57343) {
            codepoint = 65536 + (codepoint - 55296) * 1024 + (low - 56320);
            cursor += 6;
          }
        }
        if (codepoint >= 55296 && codepoint <= 57343) {
          codepoint = 65533;
        }
      }
      if (!appendCodepoint(bytes, codepoint, cap)) {
        return undefined;
      }
      continue;
    }
    const start = cursor;
    while (cursor < end) {
      const raw = text.charCodeAt(cursor);
      if (raw === 34 || raw === 92 || raw < 32) {
        break;
      }
      cursor++;
    }
    const size = cursor - start;
    if (bytes.length + size >= cap) {
      return undefined;
    }
    for (let i = start; i < cursor; i++) {
      bytes.push(text.charCodeAt(i));
    }
  }
  return undefined;
}

function releaseField(json: string, at: number, key: string, cap: number): string {
  const position = fieldAt(json, at, key);
  const bytes = position < 0 ? undefined : appendString(json, position, cap);
  if (bytes === undefined || bytes.length <= 0 || bytes.length >= cap) {
    return "";
  }
  const text = decodeUtf8(bytes);
  return text === undefined ? "" : text;
}
// Counts and validates a complete JSON array, or -1.
function arrayCount(text: string, arrayAt: number): number {
  let cursor = space(text, arrayAt);
  if (cursor < 0 || cursor >= text.length || text.charAt(cursor) !== "[") {
    return -1;
  }
  cursor = space(text, cursor + 1);
  if (cursor < text.length && text.charAt(cursor) === "]") {
    return 0;
  }
  let count = 0;
  while (cursor < text.length) {
    cursor = valueEnd(text, cursor, 0);
    if (cursor < 0) {
      return -1;
    }
    count++;
    cursor = space(text, cursor);
    if (cursor >= text.length) {
      return -1;
    }
    if (text.charAt(cursor) === "]") {
      return count;
    }
    if (text.charAt(cursor) !== ",") {
      return -1;
    }
    cursor = space(text, cursor + 1);
    if (cursor >= text.length || text.charAt(cursor) === "]") {
      return -1;
    }
  }
  return -1;
}
// Start position of array element `index`, or -1.
function elementAt(text: string, arrayAt: number, index: number): number {
  let cursor = space(text, arrayAt);
  if (cursor < 0 || cursor >= text.length || text.charAt(cursor) !== "[" || index < 0) {
    return -1;
  }
  cursor = space(text, cursor + 1);
  let count = 0;
  while (cursor < text.length && text.charAt(cursor) !== "]") {
    if (count === index) {
      return cursor;
    }
    cursor = valueEnd(text, cursor, 0);
    if (cursor < 0) {
      return -1;
    }
    cursor = space(text, cursor);
    if (cursor >= text.length || text.charAt(cursor) !== ",") {
      return -1;
    }
    cursor = space(text, cursor + 1);
    count++;
  }
  return -1;
}

// A dotted version of three numbers without leading zeros, such as 2.1.28.
export function versionValid(version: string): boolean {
  let parts = 0,
    digits = 0,
    first = 0;
  for (let i = 0; i < version.length; i++) {
    const code = version.charCodeAt(i);
    if (code === 46) {
      if (digits === 0) {
        return false;
      }
      parts++;
      digits = 0;
    } else {
      if (code < 48 || code > 57 || digits >= 9 || (digits > 0 && first === 48)) {
        return false;
      }
      if (digits === 0) {
        first = code;
      }
      digits++;
    }
  }
  return parts === 2 && digits > 0;
}

// Lowercase letters and digits, then also '.', '_' and '-'; at most 63 bytes.
export function identifierValid(value: string): boolean {
  if (value.length < 1 || value.length > 63 || value === "." || value === "..") {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    const alphanumeric = (code >= 97 && code <= 122) || (code >= 48 && code <= 57);
    if (!alphanumeric && (i === 0 || (code !== 46 && code !== 95 && code !== 45))) {
      return false;
    }
  }
  return true;
}

// 64 lowercase hex digits.
export function hashValid(hash: string): boolean {
  if (hash.length !== 64) {
    return false;
  }
  for (let i = 0; i < hash.length; i++) {
    const code = hash.charCodeAt(i);
    if (!((code >= 48 && code <= 57) || (code >= 97 && code <= 102))) {
      return false;
    }
  }
  return true;
}

// Byte order, shorter first.
export function compare(left: string, right: string): number {
  const shared = Math.min(left.length, right.length);
  for (let i = 0; i < shared; i++) {
    const a = left.charCodeAt(i),
      b = right.charCodeAt(i);
    if (a < b) {
      return -1;
    }
    if (a > b) {
      return 1;
    }
  }
  return left.length < right.length ? -1 : left.length > right.length ? 1 : 0;
}

// Whether bytes hash to sha256, 64 lowercase hex digits.
export function sha256Matches(bytes: string, hash: string): boolean {
  if (!hashValid(hash)) {
    return false;
  }
  return sha256(bytes) === hash;
}

// Parses json and checks its signature under public_hex, the app key's 64
// hex digits. Each artifact and dependency is at least 8 bytes and at most
// maximum_size. The result is valid only when everything checks out.
export function parseRelease(
  json: string,
  publicHex: string,
  maximumSize: number,
  verify: ReleaseVerify
): MeshRelease {
  const release: MeshRelease = {
    appId: "",
    sequence: 0,
    version: "",
    runtime: "",
    hostApi: 0,
    moduleApi: 0,
    dataSchema: 0,
    keyId: "",
    artifacts: [],
    dependencies: [],
    valid: false
  };
  const size = byteLength(json);
  if (size > RELEASE_JSON_LIMIT || size < 2 || json.charAt(0) !== "{") {
    return release;
  }
  const end = valueEnd(json, 0, 0);
  if (end < 0 || space(json, end) !== json.length) {
    return release;
  }
  if (publicHex.length !== 64 || typeof verify !== "function") {
    return release;
  }
  const appId = releaseField(json, 0, "app_id", 64);
  const versionText = releaseField(json, 0, "version", 32);
  const runtimeText = releaseField(json, 0, "runtime", 32);
  const keyId = releaseField(json, 0, "key_id", 64);
  const signed = releaseField(json, 0, "signature", 129);
  const sequence = releaseNumber(json, 0, "sequence");
  const host = releaseNumber(json, 0, "host_api");
  const module = releaseNumber(json, 0, "module_api");
  const schema = releaseNumber(json, 0, "data_schema");
  if (
    !identifierValid(appId) ||
    !versionValid(versionText) ||
    runtimeText.length === 0 ||
    !identifierValid(keyId) ||
    sequence <= 0 ||
    host < 0 ||
    module < 0 ||
    schema < 0 ||
    signed.length !== 128
  ) {
    return release;
  }
  const artifactsAt = fieldAt(json, 0, "artifacts");
  const artifactCount = artifactsAt < 0 ? -1 : arrayCount(json, artifactsAt);
  const dependenciesAt = fieldAt(json, 0, "dependencies");
  const dependencyCount = dependenciesAt < 0 ? -1 : arrayCount(json, dependenciesAt);
  if (
    artifactCount < 1 ||
    artifactCount > RELEASE_ARTIFACTS ||
    dependencyCount < 0 ||
    dependencyCount > RELEASE_DEPENDENCIES
  ) {
    return release;
  }
  let message =
    "mesh-zib-release-v2\n" +
    appId +
    "\n" +
    sequence +
    "\n" +
    versionText +
    "\n" +
    runtimeText +
    "\n" +
    host +
    "\n" +
    module +
    "\n" +
    schema +
    "\n" +
    keyId +
    "\n" +
    artifactCount +
    "\n";
  const artifacts: ReleaseArtifact[] = [];
  for (let index = 0; index < artifactCount; index++) {
    const at = elementAt(json, artifactsAt, index);
    const variant = at < 0 ? "" : releaseField(json, at, "variant", 32);
    const hash = at < 0 ? "" : releaseField(json, at, "sha256", 65);
    const entrySize = at < 0 ? -1 : releaseNumber(json, at, "size");
    const expected = index === 0 ? "module" : "standalone";
    if (
      variant !== expected ||
      !hashValid(hash) ||
      entrySize < 8 ||
      entrySize > maximumSize
    ) {
      return release;
    }
    artifacts.push({ variant, sha256: hash, size: entrySize });
    message += variant + "\n" + hash + "\n" + entrySize + "\n";
  }
  message += dependencyCount + "\n";
  const dependencies: ReleaseDependency[] = [];
  for (let index = 0; index < dependencyCount; index++) {
    const at = elementAt(json, dependenciesAt, index);
    const id = at < 0 ? "" : releaseField(json, at, "app_id", 64);
    const dependencyVersion = at < 0 ? "" : releaseField(json, at, "version", 32);
    const hash = at < 0 ? "" : releaseField(json, at, "sha256", 65);
    const entrySize = at < 0 ? -1 : releaseNumber(json, at, "size");
    const previous = index > 0 ? dependencies[index - 1].appId : "";
    if (
      !identifierValid(id) ||
      id === appId ||
      !versionValid(dependencyVersion) ||
      !hashValid(hash) ||
      entrySize < 8 ||
      entrySize > maximumSize ||
      (index > 0 && compare(previous, id) >= 0)
    ) {
      return release;
    }
    dependencies.push({
      appId: id,
      version: dependencyVersion,
      sha256: hash,
      size: entrySize
    });
    message += id + "\n" + dependencyVersion + "\n" + hash + "\n" + entrySize + "\n";
  }
  const publicKey = decodeHex(publicHex);
  const signature = decodeHex(signed);
  const decoded =
    publicKey !== undefined &&
    publicKey.length === 32 &&
    signature !== undefined &&
    signature.length === 64;
  const messageBytes = encodeUtf8(message);
  let verified = false;
  if (decoded && verify(signature as number[], publicKey as number[], messageBytes)) {
    verified = true;
  }
  if (!verified && decoded && message.length >= 19) {
    // 1-year legacy fallback: replace leading "mesh-zib-release-v2" (19
    // bytes) with "daochi-zib-release-v2".
    const legacy = encodeUtf8("daochi-zib-release-v2" + message.slice(19));
    verified = verify(signature as number[], publicKey as number[], legacy);
  }
  if (!verified) {
    return release;
  }
  release.appId = appId;
  release.sequence = sequence;
  release.version = versionText;
  release.runtime = runtimeText;
  release.hostApi = host;
  release.moduleApi = module;
  release.dataSchema = schema;
  release.keyId = keyId;
  release.artifacts = artifacts;
  release.dependencies = dependencies;
  release.valid = true;
  return release;
}
