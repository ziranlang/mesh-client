import { parseJson } from "ziran";
import { isObject } from "../json/json";
import { byteLength } from "../text/utf8";

export function validId(id: string): boolean {
  if (!id.length || id.length > 160) {
    return false;
  }
  for (let i = 0; i < id.length; i++) {
    const c = id.charCodeAt(i);
    if (!(
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 46 ||
      c === 95 ||
      c === 58 ||
      c === 45
    )) {
      return false;
    }
  }
  return true;
}

function integer(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Math.floor(value) === value &&
    value >= 0 &&
    value <= 9007199254740991
  );
}

export function validCursor(cursor: string, since: number): boolean {
  if (cursor === "") {
    return true;
  }
  if (byteLength(cursor) > 511) {
    return false;
  }
  const parsed = parseJson(cursor);
  if (!parsed.ok || !isObject(parsed.value)) {
    return false;
  }
  const value = parsed.value;
  return (
    integer(value.version) &&
    value.version > 0 &&
    value.version >= since &&
    typeof value.collection === "string" &&
    value.collection.length <= 64 &&
    validId(value.collection) &&
    typeof value.id === "string" &&
    validId(value.id)
  );
}
