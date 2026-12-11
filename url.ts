import { decodeUtf8, encodeUtf8 } from "../text/utf8";
import {
  zx_mesh_url_valid,
  zx_mesh_normalize_url,
  zx_mesh_join_url,
  zx_mesh_join_websocket_url
} from "./url.c";

export const urlValid = zx_mesh_url_valid as (text: string) => boolean;
export const normalizeUrl = zx_mesh_normalize_url as (
  text: string
) => string | undefined;
export const joinUrl: (base: string, path: string) => string | undefined = (
  base: string,
  path: string
) => zx_mesh_join_url(base, path, encodeUtf8, decodeUtf8) as string | undefined;
export const joinWebSocketUrl: (base: string, path: string) => string | undefined = (
  base: string,
  path: string
) =>
  zx_mesh_join_websocket_url(base, path, encodeUtf8, decodeUtf8) as string | undefined;
