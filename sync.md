# Mesh resumable sync pages

`sync.c` implements the original Mesh resumable record-download flow: signed
`POST /api/v1/sync` page transactions from `records.ts`, advanced by explicit
polls with cancellation, one page per transaction. It is a 1:1 port of the
wire policy of the mesh client used by Entity and Habits
(`git.waozi.xyz/ziranlang/mesh-client`, pinned revision `490dd3045692...`:
`sync_flow.zi` page state, requests and acceptance; `async_sync.zi` flow
stages and recovery; `sync.zi` single-shot requests, caller reply capacity
and registration caching). The module is pure protocol
policy: no UI, storage, clock, randomness, login or network of its own. The
host owns account/node-scoped durable page state and atomically merges each
accepted page. The typed `sync.ts` entry uses the same C implementation on
Linux, Android and the browser.

Passing a null host selects the original's single-shot request instead: one
signed sync transaction for a prepared body, with no page state at all.
`sync-http.ts` binds the node HTTP service behind `startSync`, mirroring
`records-http.ts`.

```ts
import {startRecords} from "../../modules/mesh/records";
import {startSync} from "../../modules/mesh/sync";

const operation = startSync(options, {
  load: state => { /* copy durable state for this account/node */ return true; },
  prepare: maximumRecords => buildBody(maximumRecords),
  save: state => { /* durably persist a state transition */ return true; },
  accept: (response, next) => { /* merge the page atomically */ return true; },
}, startRecords, transport);
// Poll on application ticks while state is "pending". Cancel when navigating
// away or switching accounts. The starter is injected, so tests and callers
// can substitute any records-compatible operation.
const result = operation.poll();
```

```ts
import {sync} from "../../modules/mesh/sync-http";

// The original's single-shot request: one signed transaction, no paging.
const result = sync({...options, body}, null);
```

## Page state

`SyncPageState` is the only durable shape: `enabled` (the node paginates this
download), `pending` (a page batch is in progress; continuation pages are
download-only) and `cursor` (the raw `record_cursor` JSON last accepted by
the node, at most 8,191 UTF-8 bytes; empty when none). The host loads it
before the first byte, persists only the enable-paging transition through
`save` and carries every accepted page cursor durably inside its `accept`
merge; the module never keeps its own copy.
State must be scoped to one account and node; cursors from another scope are
stale by definition and are restarted, not replayed.

A saved cursor whose `version` lies behind the request body's
`since_server_version` was left by a download that began at an earlier
position; the node refuses a cursor before since, so
`restartStaleSyncPage` drops it and the download restarts at the request's
position. A cursor at or after since continues its download. An unparsable
or over-long saved cursor is never dropped silently: building the page
request fails with result 3, as in the original.

## Single-shot requests

A null host is the original `BeginSync` with a null `flow.prepare`: the body
is taken verbatim from `options.body` (an empty body ends the flow with
result 3 before any byte is sent) and sent as one signed sync transaction.
No `load`, `save`, `accept` or page state exists; the ready result reports
the response status, body and registration hint. The capacity and transport
recovery paths are paged-flow behavior only - a size or transport failure
ends a single-shot request with result 6 - while replay recovery and device
re-registration stay inside the records operation in both modes, exactly
like the original's stage-3 recovery.

## Page requests

`buildSyncPageRequest` copies the application body's known fields, in the
original order and as raw JSON text (numbers, strings, objects stay
byte-identical): `protocol_version`, `app_id`, `user_id_hash`, `client_id`,
`since_server_version`, `client_clock`, `client_capabilities`,
`encrypted_records`, `public_id`, `include_metadata`, `record_encoding`.
Every other selector — legacy snapshot requests such as `bootstrap`,
`full_sync_requested` or `last_server_state_hash` — is excluded: a page
never replaces an entire local account. The request always starts with
`{"encrypted_records_only":true,"record_limit":<limit>}` with the limit as
one to three decimal digits, bounded to 1–200 (64 by default). During a
continuation (`downloadOnly`, i.e. `enabled && pending`) `encrypted_records`
is replaced with `[]`, so queued uploads cannot extend a restore. A valid
saved cursor is appended raw as `"record_cursor"`. The request must fit the
original body budget (body bytes plus 16,384 slack); invalid bodies,
limits or cursors yield `undefined` and the flow ends with result 3 before
any bytes are sent.

The reply capacity is the caller's `maxBytes` (the original `output`
buffer): whole bytes from 1 to 5,242,880, forwarded to every page's record
request and validated before anything starts, with invalid capacities
ending the flow as result 3. The default is 5 MiB. A response larger than
the configured capacity surfaces as the transport failure `size`, which
drives the same enable-paging and halving recovery regardless of the
configured capacity.

## Page acceptance

`acceptSyncResponse` validates before anything is merged: the response is
one complete JSON object; with paging disabled it accepts only non-paged
responses (marker `encrypted_records_only` absent or not `true`) and keeps
the state unchanged; with paging enabled the marker must be `true` and
`protocol_version` must be `6`; `server_version` must be an integer not
behind the request's `since_server_version`; `changes` must be an object;
`changes.encrypted_records` may be absent (an empty page, as the released
server omits empty arrays) or an array of at most `limit` records; a saved
cursor must parse and not sit ahead of `server_version`. `changes_complete`
`true` requires the cursor to be absent or `null` and completes the download
(state kept, cursor cleared, not pending). Otherwise it must be `false` with
at least one record and a cursor whose `version` lies within
`[since, server]`, parses as `{version,collection,id}` (integer version,
non-empty collection/id of at most 1,023 UTF-8 bytes each) and sorts
strictly after the previous cursor (version, then collection, then id, bytewise).
Only then does the flow hand the response and the separate next state to
`host.accept`. The flow adopts the next state — and the next page is built
from it — only after the host reports the merge committed, so a rejected or
interrupted merge leaves the previous cursor durable and no record is
skipped. A merge that reports failure ends the flow with result 3; the next
operation resumes from the committed cursor as a download-only continuation.

## Flow

Each page is one `records.ts` operation started through the injected
starter, so the signed `mesh-tx-v1` transaction, replay recovery, device
re-registration and the current-clock session gates are the record module's
own behavior; the flow snapshots its options once and builds one fresh
`RecordOptions` per page with the prepared body and the caller capacity.
Like the original's session registration cache, the flow adopts the
freshest registration hint each committed page produced and passes it to
the following pages, so one operation registers the device at most once; a
page that cannot cache a registration clears the hint and the next page
registers again. The bound session snapshot is shared by every page of the
operation. `prepare` is called again for every attempt with the current
maximum (0 during download-only pages), like the original's
`PrepareNextSync`. A page answer of `6` with the transport error `size`
(the response exceeded the configured reply budget) recovers like the
original capacity path: with paging not
yet enabled the flow saves `{enabled:true,pending:true}` durably and retries
download-only; otherwise it halves the record limit (64 → 32 → … → 1) and
retries, ending with result 6 when a single record still does not fit. Other
transport failures (result 6) are re-sent at most twice on a fresh,
re-signed transaction — a budget shared by the capacity and transport paths
and reset after each committed page, exactly like the original
`transfer_retries`. All other results propagate: authentication rejection
(7), signing or randomness failure (5) and every records-terminal code end
the flow without a retry; a records result of 3 (payload) propagates as 3.
The ready result reports the last page's status and body with the flow's
scope snapshot and the freshest registration hint any page produced.
Cancellation cancels the in-flight page and releases the signer references;
durable progress is untouched because it only ever advances inside
`host.save`/`host.accept`. Errors preserve the Mesh result numbers: 1
invalid origin, 2 invalid identity or foreign session, 3 invalid payload or
rejected merge, 5 signing or randomness failure, 6 request failure, 7
authentication rejection.
