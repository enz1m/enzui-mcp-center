# Broker IPC protocol

## Transport

- Unix stream socket: `$XDG_RUNTIME_DIR/enzui/center.sock` by default.
- Runtime directory mode: 0700. Socket mode: 0600.
- Both peers check `SO_PEERCRED` and accept only their effective UID.
- Every message is `u32` big-endian byte length followed by one UTF-8 JSON value.
- A frame must contain 1 through 1,048,576 bytes.
- Unknown fields are rejected on security-sensitive envelopes.

This is intentionally not MCP. MCP remains between a harness and
`enzui-mcp`; the internal protocol can enforce Linux-local identity, app
lifecycle, and strict bounds without exposing those details as model tools.

## Authentication

1. The daemon sends `Challenge { version: 2, nonce }` with a fresh 32-byte nonce
   encoded as 64 lowercase hexadecimal ASCII characters.
2. The peer generates its own independent random 32-byte nonce and sends
   `Authenticate { version: 2, role, credential_id, client_nonce, proof }`.
3. The daemon loads that non-revoked role-specific credential and verifies:

```text
HMAC-SHA256(
  credential_secret,
   "enzui-center-v2" || NUL || u32be(2) ||
   LP(direction) || LP(nonce) || LP(client_nonce) || LP(role) ||
   LP(credential_id) || u32be(peer_uid)
)
```

`LP(text)` is the UTF-8 byte count as u32 big-endian followed by the UTF-8 bytes.
Nonces are hashed in their lowercase hex text representation, not decoded bytes.
`direction` is `client` for the Authenticate proof and `broker` for the reply.
`role` is `agent`, `app`, or `control`. Proofs are lowercase hex HMAC-SHA256.

4. The daemon sends `{"status":"accepted","display_name":"...","proof":"..."}`
   with the broker-direction proof over the same transcript, or closes.
5. The client verifies this proof before sending registration or other payloads.
   A bare acceptance, reflected client proof, or replay with another client nonce
   is rejected. Authentication has a five-second total time budget.

The proof prevents replay and binds role, credential, protocol version, and
Unix UID. The credential file is a capability and must be isolated from other
same-UID processes by the app/harness sandbox where adversarial isolation is
required.

Credential files remain version **1**, independently of wire version 2:

```json
{"version":1,"kind":"app","id":"dev.enzim.Example","display_name":"Example","secret":"64 lowercase hex characters"}
```

The secret is decoded to 32 bytes before HMAC. Files must be regular, user-owned,
not symlinks, and inaccessible to group/others. Enrollment creates mode 0600 files.

Golden vector (independently computed with Python `hmac` / `hashlib.sha256`):
secret = 32 bytes of `07`, server nonce = `00` repeated 32 times, client nonce =
`11` repeated 32 times, role = `app`, ID = `dev.enzim.Example`, UID = 1000.

- Client proof: `1508d966e9c00e537d2c30bb4a93bbf29616e2354a0b016ff9f26e385ee6c16e`
- Broker proof: `53b79c21ffb5c3b55021bd657b5fa52f874c0fa86cb19a0e9cd149afc445abfe`

## Agent Connections

An authenticated agent connection carries one `AgentRequest` and one
`AgentResponse`, then closes. `enzui-mcp` keeps one random session UUID for its
process lifetime and includes it in every request. This makes a session consent
grant specific to one enrolled credential and one adapter process.

Operations are list apps, list functions, inspect function, invoke, and internal
cancel invocation / end session. Internal operations are not additional MCP tools.
`{"operation":"end_session"}` clears that enrolled agent/session's pending
consent and ephemeral grants and cancels its active invocations. The adapter
sends it on normal EOF, SIGINT or SIGTERM shutdown; abrupt termination cannot
guarantee delivery. Persistent permissions are unaffected.
Transport EOF cancels active request tokens before the SDK drains responses, so
app work is not left running during that grace period. All MCP output, including
SDK Invalid Request replies, has a five-second write-through-flush deadline.

The agent cancels using its request UUID on a second authenticated connection
when MCP sends `notifications/cancelled`. The broker checks both enrolled agent
and session ownership. Each app invocation has a separate broker-generated UUID:
reusing a request ID after completion cannot make late app events affect a new
call. Duplicate live request IDs are rejected, never overwritten.

When an `enzui_call` result contains a supported `mime_type` and matching
base64 image `data`, the adapter returns an MCP image block alongside the text.
It omits the image bytes from the text copy and preserves them in structured
content. The function still declares its output schema and `max_result_bytes`.

## App Connections

An app connection is long-lived. Its first post-authentication message must be
one registration whose app ID exactly matches the credential ID. The broker
refuses duplicate live registrations.

The daemon can then send `Invoke` and `Cancel`. The app returns accepted,
progress, completed, failed, or cancelled events. Only terminal events complete
the broker request. Invocation UUIDs are bound to the registered app connection.

Registration limits:

- 256 functions per app.
- 128 KiB per input/output schema.
- Object-root JSON Schema for input and output; actual arguments/results must
  also be objects, even in older drafts where `$ref` ignores sibling `type`.
- 512 KiB hard maximum result; 64 KiB descriptor default.
- IDs contain only ASCII letters, digits, `.`, `_`, and `-`, up to 128 bytes.
- Titles and descriptions are bounded.

App discovery includes the installed-manifest and connected-bridge status.
Function inspection returns the manifest fingerprint. An invocation may pass
it as `expected_manifest` to require the inspected registration through
activation and dispatch. A mismatch returns `manifest_changed`.

The broker compiles schemas at registration and validates arguments and terminal
results on every call. The supported reference profile is **acyclic local JSON
Pointers**, with bounded expanded size/depth and a linear regex engine. External,
dynamic/recursive, URI-percent-escaped and named-anchor references are unsupported
(JSON Pointer `~0`/`~1` escapes are supported). A root `$id` is
allowed, but nested schema resource identifiers (`$id` or legacy `id`) are not:
they would change the namespace used by the root-pointer complexity check.
Ordinary properties named `id` and data defaults remain supported.

The daemon admits at most 64 apps and 48 concurrent invocations within 128
connections, retaining headroom for discovery, control and cancellation. The
stdio adapter admits at most 32 concurrent broker calls. Queue saturation fails
closed rather than consuming one-shot consent while waiting for an app queue.
A call whose invocation message would exceed the 1 MiB frame once the broker adds
its envelope fails with `invalid_input` before consent is consumed; a message the
app connection still cannot encode fails only that invocation, not the connection.

## Control Connections

Control uses a separate credential created by `enzui-center init`. One
authenticated connection carries one request for pending consent, decisions,
credential metadata, persistent permissions, revocation, or activity history.

A consent dialog should wait rather than poll: `{"operation":"wait_pending",
"since":<version or null>,"timeout_ms":<n>}` answers `pending_version` with the
current requests and a `version` as soon as the pending set differs from
`since`, otherwise when the set changes, a consent expires, or the timeout passes
(at most 30 s). Pass the returned `version` back as `since`. `list_pending`
remains for one-off reads. Each pending request carries `arguments_sha256`, the
digest of the arguments a `once` approval (and a `session` approval of a
`destructive` function) is bound to, and `arguments_preview`: those arguments as
complete pretty JSON (absent for an empty object), limited to 256 KiB. Larger
requests that would need a prompt are refused before approval. Only the control role
receives pending requests; the audit log still never stores arguments.

### What a call changes

A `mutating` or `destructive` function whose `required_capabilities` contain
`consent.describe` can say what a call would change. Before asking a person about
such a call, the broker starts the app if needed and sends a `describe` frame with
the same fields as `invoke`. The app looks the item up in its own data, changes
nothing and completes with
`{"rows":[{"label":"mail","value":"…","quoted":true}],"complete":true,"version":"…"}`.
`quoted` marks a name or text somebody wrote; `cut` marks a value whose end the app
left out. Both default to false.

A person is asked only about an answer the prompt can show. When the app does not
answer within 12 s including its start, fails with `loading` or `app_busy`, or sends
something else, the agent gets `try_again`. Every other failure of the app reaches the agent
as `target_unavailable`, without the reason, because nobody has allowed the agent
to learn anything yet.

An app whose functions need an open document ends its worker with status 0. When no window
of the app registers within two seconds of that, the agent gets `nothing_open`.

The pending request then carries `subject`, at most twelve rows. A `value` is one
bounded line: quoted text stands in quotation marks, characters that would be
invisible, reorder the line or look like another one are spelled out, and `…` after
the text marks a shortened value, whose longer text is in `full`.
`subject_complete` is set when the rows say everything the arguments do and nothing
was shortened. `subject_unknown` is set for a `destructive` function that has no
description. Values are untrusted text from the app's data.

A positive decision binds the exact call to `version`. The next matching
`invoke` frame carries it as `approved_subject`, and the app must fail with
`target_changed`, without acting, when the item no longer has that version. A
`session` grant of a `destructive` call keeps the binding for every use and ends
at the first `target_changed`.

A `deny` decision is remembered briefly: the same agent session retrying the same
function with the same arguments within 60 s gets `permission_denied` instead of a
new prompt; other arguments, other sessions and later retries are asked as usual.

`list_audit` is newest-first and accepts a 1..=100 limit, an exclusive event-ID
cursor, and exact agent/app/function/outcome filters. Rows contain a request UUID,
timestamp, IDs, optional enrolled display names, and an outcome enum. They never
contain arguments, results, response/error text, schemas, client metadata, or
secrets. `clear_audit` deletes all rows or rows older than a supplied timestamp.
The 30-day/10,000-row retention policy applies only to audit data; persistent
permissions, credentials, and current contract digests have no age expiry.

Settings and other trusted presenters use this authenticated control interface.
See [Activity History](ACTIVITY_HISTORY.md) for the query and retention contract.

## Compatibility

The broker accepts authenticated wire versions 2 and 3. Both use existing
version-1 credential files. Applications connect through the framework's
authenticated center connector.

## Version 3 commit reports

The initial challenge advertises version 2. To opt into commit reports, send
`Authenticate.version = 3` and use the `enzui-center-v3` domain followed by NUL
and `u32be(3)` in the proof transcript. The broker acceptance includes
`wire_version: 3` and the ordered capabilities `app_commit_reports_v1` and
`agent_commit_report_history_v1`. The broker proof appends each capability as
a length-prefixed string after the UID, without an extra count field.

A v3 client may retry v2 once if a legacy broker closes without sending any
acceptance bytes. The retry must remain within the original five-second
authentication budget. Partial frames and invalid proofs fail authentication.

An eligible v3 invocation can send an app commit report using the invocation
ID from the broker. Only the original app connection may report it. The
broker retains up to 1,024 active and recently ended identities. A report can
arrive for up to ten minutes after an invocation ends.

The broker acknowledges reports with one of `persisted`, `already_persisted`,
`unknown_invocation`, `expired`, `refused`, or `storage_unavailable`. A
report records the app's assertion of a side effect and leaves the original
invocation result intact. Side effects may require separate confirmation.

The control role can read all reports. Each agent can query only its own
reports using `commit_reports` on `enzui_apps`, with a page size of 1 through
100. This parameter is mutually exclusive with app discovery parameters. The
wire message types are in [commit_reports.rs](../src/commit_reports.rs).

## Target consent and fresh review

An invocation may specify `require_once: true` to require one-shot review even
when a session or persistent function allow exists. Deny rules still apply. The
Assistant uses this for turns influenced by outside content. App-wide grants
still hold. The authenticated broker
dialog is the single review surface for broker calls.

Settings can advertise `consent.exact-target` on `desktop.open` and
`settings.change`. Older brokers see only Once. A supporting broker binds
remembered grants to the argument digest (empty launch folder equals absent).
Files supplies the parent from current_folder and rechecks it at execution.
Text uses a document identifier scoped to the editor instance. Inserting text
requires an exact active document and a fresh decision. These apps advertise
Once plus the same capability so old brokers cannot broaden consent.
Mail scopes paging by mailbox. Calendar scopes queries by date range.
Browser targets without stable identities, including numeric page handles,
require one-time review. Persistent selectors include a bounded subject label.
Pass its entire function key back unchanged for revocation. Render the
function label for people. The audit history contains no argument previews.

## App-wide grants

A person can let one agent use one app without asking. `look` covers functions
that read, `change` adds functions that add or change something, and
`everything` adds destructive and external functions. The broker derives the
grant a function needs from its registered risk and its own table in
[grants.rs](../src/broker/grants.rs). Functions that offer only one-time consent
need `everything` unless that table lists them. Browser functions that act on a
page and `desktop.open` are never covered.

A pending request lists the grants it offers in `app_grants`. Resolve it with
the decision `app_look`, `app_change` or `app_everything`.
`{"operation":"set_app_grant","agent_id":"…","app_id":"…","grant":"look"}`
replaces a grant, and `null` removes it. Lowering or removing one also drops the
agent's one-shot and session grants and pending requests in that app, and
cancels its running calls there. `list_permissions` returns `app_grant` and the
possible `available_grants` for these records.

A function that an app adds, or that now needs a smaller grant than before, is
not covered by an earlier `look` or `change` grant until the person chooses
again; its request has `new_function` set. With `require_once`, an external
function without the app's own user review asks once even under `everything`.
A stored `never` for a function overrides every grant.
