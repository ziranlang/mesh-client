import { start, poll, cancel } from "../http/text";
import { startAccount, startDeletion } from "./account";
import type { AccountAction, AccountOptions, DeletionOptions } from "./account";

export function account(options: AccountOptions, action: AccountAction) {
  return startAccount(options, action, { start, poll, cancel });
}

export function deleteAccount(options: DeletionOptions) {
  return startDeletion(options, { start, poll, cancel });
}
