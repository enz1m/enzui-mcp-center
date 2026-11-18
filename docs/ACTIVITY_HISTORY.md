# Activity History Backend

`enzui-center` keeps a metadata-only invocation history. Settings and other
trusted frontends access it over the private Unix socket using the
authenticated `control` role.

## Stored activity fields

Each row contains only:

- monotonically increasing event ID;
- agent request UUID, used to correlate lifecycle events from one attempt;
- timestamp in Unix milliseconds;
- enrolled agent credential ID;
- app ID;
- function ID;
- bounded outcome enum.

The control response may join the current enrolled display names for the agent and
app. Names are presentation metadata and are never authorization identities.

Activity history excludes invocation arguments, results, response text, app
errors, schemas, MCP `clientInfo`, and credential secrets. A pending consent
request is a separate record. It carries a digest and a bounded arguments
preview for the authenticated consent presenter. See
[the consent protocol](IPC_PROTOCOL.md#control-connections).

## Control API

All operations require the enrolled control credential and the same mutual-v2
authentication and same-UID/private-socket checks as other management operations.

- `list_audit` returns newest-first records. It accepts an exclusive numeric
  cursor, a limit from 1 through 100, and optional exact agent/app/function/outcome
  filters. `next_cursor` continues the same query.
- `clear_audit` deletes all history when `before_unix_ms` is absent, or only rows
  older than the supplied timestamp.
- `list_credentials` returns identity, display name, kind, revocation state, and
  enrollment time. It never returns a secret.
- `list_permissions` returns persistent rules with update times and optional
  joined display names. The IDs remain authoritative.

The CLI exposes these control operations through `enzui-center credentials`,
`enzui-center history list`, and an explicit `enzui-center history clear --all`
or `--before-unix-ms TIMESTAMP`.

## Retention and storage

Activity rows are retained for at most 30 days and 10,000 rows. Pruning runs on
database open and after audit insertion. SQLite secure deletion is enabled,
temporary tables remain in memory, the WAL auto-checkpoints, and retained journal
space is capped at 8 MiB.

The 30-day policy applies only to activity history. Enrolled credentials,
persistent allow/deny rules, and current function-contract digests have no age
expiry. They remain until explicit revocation, replacement, or contract lifecycle
rules remove them.

The state directory is user-owned mode 0700 and the database is mode 0600. The
service also uses `UMask=0077`, private runtime/state directories, and no core
dumps. This is native per-user Linux file protection, not application-level
database encryption; the documented same-UID threat-model limitation still
applies. No sensitive invocation payload is retained for encryption to protect.

## Frontend constraints

A settings frontend should keep the control credential outside ordinary app and
agent sandboxes, paginate every history query, treat display names as untrusted
text, and render outcomes from the enum rather than server-provided prose. It
should require an explicit confirmation before clearing history. The frontend must
not add payload capture, response previews, arbitrary SQL, or direct database
access.
