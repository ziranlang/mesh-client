import { native } from "ziran";

export const validPasswordText: (text: string) => boolean = native(
  "mesh.validPasswordText"
);
export const newBackupPassword: (text: string) => boolean = native(
  "mesh.newBackupPassword"
);
