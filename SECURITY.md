# Security Policy

## Threat Model

The broker protects one desktop user from accidental cross-agent authorization, confused-deputy behavior, unapproved app functions, malformed IPC, and network exposure. Every harness installation and app receives a separate revocable capability credential.

Linux discretionary file permissions do not isolate mutually hostile processes running under the same UID. An unsandboxed same-UID process may be able to read another process's credential or inspect its memory. Production agent harnesses and apps should be sandboxed with access only to their own credential and the broker socket. Use separate UIDs when hostile-code isolation is required.

## Reporting

Report vulnerabilities privately to the repository owner. Do not include real invocation arguments, outputs, or credentials in reports.

## Invariants

- Missing consent denies calls outside the enrolled Assistant’s built-in desktop reads.
- Authorization is checked for every invocation and keyed by enrolled credential ID.
- Arguments, results, response/error text, schemas, client metadata, and secrets are
  not logged or placed in audit rows.
- IPC frames, schemas, registration counts, concurrent calls, and results are bounded.
- The broker binds no network socket.

Wire v2 authenticates both peers with direction-separated HMAC-SHA256 bound to
fresh client/server nonces, role, credential ID and kernel UID. Clients reject
bare acceptance or reflected proofs. The credential file version is independent
and remains 1. There is no v1 wire downgrade.

Cancellation is scoped to the enrolled agent and session. App event IDs are
broker-generated and checked against the exact app connection, preventing stale
replies or another connection from completing a call. Credential rotation also
invalidates previously authenticated connections, not just future handshakes.

Limits include 128 live connections, 64 connected apps, 48 concurrent invocations,
256 functions per app, 128 pending consent requests, 4096 grants of each ephemeral
kind, 1024 enrolled credentials/permission records, and 200 invocation attempts per
credential per minute. Schemas use a bounded acyclic local-reference profile with
linear-time regex matching. External references are not fetched. Audit retention
is 30 days and at most 10,000 rows, applied during operation as well as startup;
query pages are limited to 100. This expiry applies only to activity rows, not to
credentials, persistent permissions, or current contract digests.

Audit and settings data are available only through the mutually authenticated
control role. Credential listings omit secrets, and activity records expose only
request correlation IDs, timestamp, enrolled identity/function IDs, display names,
and an outcome enum. SQLite secure deletion, in-memory temporary storage, bounded
WAL retention, mode-0600 database files, and a mode-0700 state directory reduce
local disclosure. The database is not application-level encrypted, so the stated
same-UID and sandboxing limitations still apply.

The stdio adapter bounds each input line to 1 MiB before the SDK accumulates it,
limits active calls to 32 and pending output writes to 64, and closes stalled
output after five seconds, including SDK validation replies written from its
receive path. It uses rmcp 3.2.0, which reaps completed send tasks. Transport EOF
immediately cancels live requests rather than waiting through SDK response drain.
Normal EOF/SIGINT/SIGTERM ends the adapter session in the broker; abrupt process
death can leave unreachable ephemeral grants until app disconnect/broker restart.

One-time approvals bind the exact arguments. Desktop mutations in Settings
declare one-time approval only. Cancellation is cooperative and cannot roll back effects, and a timeout is not proof that an effect
did not happen. Apps must honor deadlines and implement idempotency where needed.
