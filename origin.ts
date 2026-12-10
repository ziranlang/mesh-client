import { native } from "ziran/host";

// Entity's origin contract rejects user information, paths and request
// parameters. Plain HTTP is accepted on loopback.
export const nodeOrigin: (text: string) => string = native("mesh.nodeOrigin");
