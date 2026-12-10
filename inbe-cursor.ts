import { native } from "ziran";

export const validId: (id: string) => boolean = native("mesh.inbeValidId");

export const validCursor: (cursor: string, since: number) => boolean =
  native("mesh.inbeValidCursor");
