import { zx_mesh_origin } from "./url.c";

// Entity rejects user information, paths and parameters. HTTP is loopback only.
export const nodeOrigin = zx_mesh_origin as (text: string) => string;
