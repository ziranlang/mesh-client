export declare function zx_mesh_origin(text: string): string;

export declare function zx_mesh_url_valid(text: string): boolean;

export declare function zx_mesh_normalize_url(text: string): string | undefined;

export declare function zx_mesh_join_url(
  base: string,
  path: string,
  encode: unknown,
  decode: unknown
): string | undefined;

export declare function zx_mesh_join_websocket_url(
  base: string,
  path: string,
  encode: unknown,
  decode: unknown
): string | undefined;
