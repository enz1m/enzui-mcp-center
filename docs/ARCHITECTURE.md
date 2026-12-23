# enzUI Agent Broker Architecture

## Goals

- One per-user Linux service routes agent calls to all running enzUI apps.
- Apps expose typed, schema-described functions with minimal framework code.
- Every invocation is authorized for one enrolled agent installation, app, and function.
- MCP discovery stays small and cache-stable regardless of the number of apps/functions.
- The default is fail-closed and data-minimizing.

## Processes

```text
MCP host
  -> launches enzui-mcp --credential harness.credential.json over stdio
  -> authenticated Unix IPC
enzui-center (per-user daemon)
  -> policy + audit + routing
  -> authenticated Unix IPC
enzUI email application
```

`enzui-mcp` is a transport adapter, not a second policy service. It exposes MCP over stdio because stdio is broadly supported and naturally gives each harness an independent broker credential. The daemon never trusts MCP `clientInfo` for authorization.

## MCP Surface

The adapter always advertises exactly four tools:

1. `enzui_apps`: concise app catalog with query/cursor/limit.
2. `enzui_functions`: concise function catalog for one app.
3. `enzui_function`: one complete function schema and policy description.
4. `enzui_call`: invoke one function with JSON arguments.

This is the catalog, inspect, execute pattern recommended by MCP client guidance. It avoids dynamic tool arrays, preserves prompt caching, and prevents hundreds of schemas from entering model context. Large app results must be paginated by the app; the broker enforces descriptor and result byte limits.

## IPC

The daemon listens at `$XDG_RUNTIME_DIR/enzui/center.sock`. The parent directory is created mode 0700 and the socket mode 0600. Connections use big-endian length-prefixed JSON frames, currently wire protocol version 2, with a 1 MiB frame limit. Clients may negotiate version 3 commit reports. Credential-file version remains 1.

The server first sends a random challenge. The peer responds with its role,
credential ID, independent client nonce and HMAC-SHA256 proof. The server replies
with a direction-separated proof over the same transcript. Both proofs bind the
protocol, both nonces, role, credential ID and kernel UID. Both peers verify
`SO_PEERCRED` and reject bare acceptance or proof reflection. See
`docs/IPC_PROTOCOL.md` for the exact transcript and golden vectors.

Roles:

- `agent`: short-lived request connections from `enzui-mcp`.
- `app`: long-lived registration/invocation connections from an enzUI process.
- `control`: permission decisions and credential revocation. Enrollment is a
  local CLI operation against the private store.

## Identity Boundary

Each MCP harness installation receives a different random credential ID/secret pair. Policy keys use the credential ID, never the claimed agent/model name. Revocation invalidates that one installation.

Unix cannot strongly isolate mutually hostile processes running as the same UID. Mode-0600 credentials become a meaningful boundary when harnesses are sandboxed so they can read only their assigned credential. Stronger deployments must use Flatpak portals, AppArmor/Landlock, separate UIDs, or another OS-enforced secret provider. This limitation is explicit rather than hidden behind `clientInfo` or process-name checks.

Apps also enroll independently. Package installation should provision their credential; a development CLI flow is provided. A malicious same-UID unsandboxed process can otherwise impersonate an app if it can read that app's credential.

## Permission Model

The authorization tuple is `(agent credential, app ID, function ID)`. Unknown tuples fail closed and create a pending consent request. The control API supports:

- `once`: consume one grant on the next retry in the same agent session whose
  arguments match the call that raised the request (SHA-256 of the arguments as
  JSON with object keys sorted, carried as `arguments_sha256` in the pending
  request). A call with other arguments needs its own approval and supersedes an
  undecided request for the same function.
- `session`: allow only this adapter process session. Session grants cover the
  function with any arguments, except for `destructive` functions, where they are
  bound to the approved arguments like `once`.
- `always`: persist an allow rule.
- `deny`: reject this request without creating a rule.
- `never`: persist a deny rule.
- `app_look`, `app_change`, `app_everything`: persist a grant for the whole app;
  see [App-wide grants](IPC_PROTOCOL.md#app-wide-grants).

Function declarations can restrict which grant scopes are offered. The desktop consent presenter and the CLI use the same authenticated control interface to resolve requests. The broker enforces decisions on each invocation.

## App Contract

An app registers metadata plus function descriptors. A descriptor contains a stable function ID, concise title/description, JSON Schema 2020-12 input/output schemas, risk class, allowed consent scopes, required platform capabilities, cancellation/progress support, and maximum result bytes.

The daemon validates descriptors on registration and validates invocation input and output. Calls carry an invocation UUID, authenticated agent identity display data, session ID, deadline, and cancellation intent. Terminal app results are exactly one of completed, failed, or cancelled.

The framework connector converts inbound calls to typed messages and emits result
events from normal application update work. IPC must not directly mutate the UI
model. A broker test does not establish GUI lifecycle compatibility; integration
must be checked against the actual framework and application versions.

## Persistence And Privacy

SQLite stores enrolled identities, persistent permission rules, function-contract
digests and metadata-only audit records. Secrets and database files are mode 0600.
A remembered target rule stores a digest of the normalized subject and a
bounded label for review and revocation. This can include the setting and value,
folder and parent, open document identifier, mailbox, review ID, date range,
app name or a plain HTTPS address without query or fragment. The broker stores no
full argument object, output, response/error text, schema or client metadata. Audit records carry a request UUID for lifecycle correlation,
not invocation content. The authenticated control API provides bounded history,
credential-metadata and permission reads for Settings. Audit alone is pruned to 30 days /
10,000 rows both during operation and at startup. Credentials, persistent rules,
and current contracts do not expire by age.

SQLite uses secure deletion, memory-only temporary storage, bounded WAL retention,
and the private per-user state directory. This is filesystem protection rather
than application-level encryption and does not strengthen the documented same-UID
boundary. See `docs/ACTIVITY_HISTORY.md`.

Session grants, once grants and pending requests live only in daemon memory.
App disconnect clears pending requests and once grants. Session grants survive
idle worker exit only for an installed app with the same credential and catalog.
Ending the session, replacing the contract, revoking the credential or restarting
the broker clears those grants. Pending requests expire after ten minutes. Changed
function contracts invalidate persistent allows, not denies. Revocation clears
ephemeral grants and requests cancellation of affected live calls.

## Current Non-Goals

- Network MCP transport. Remote access requires OAuth 2.1 and TLS and is intentionally absent.
- Trusting tool annotations, app schemas, `clientInfo`, PID, executable path, or socket possession as identity.
- UI automation or a renderer's development protocol.
- Generic unbounded output streaming into model context.

## Runtime worker budget

The daemon and stdio bridge cap their asynchronous worker pools at two threads,
using one when the process has one available CPU. Blocking I/O remains on Tokio's
separate blocking pool. The configured async limit is independent of inherited
`TOKIO_WORKER_THREADS`, so a many-core host does not create one idle async worker
per CPU for each bridge. This limits the service runtime, not the application
workers or operating-system scheduler. Concurrent I/O remains asynchronous.

## Installed manifest cache admission

Catalog signatures include device, inode, size, modification and change times,
owner, mode and link count. A hardlink or an edit that restores the original
modification time therefore triggers fresh bounded manifest admission. The open
file stamp must remain unchanged through reading; invalid declarations disable
activation until a valid installed declaration is read again.
