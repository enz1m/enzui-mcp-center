# Installed applications and background activation

## Ownership and lifecycle

Packages install `/usr/share/enzui/agent-apps/APP_ID.json` plus
`/usr/lib/systemd/user/enzui-agent-APP_ID.service`. A manifest contains schema 1,
the exact existing v2 `registration` (app metadata and function descriptors), and
`activation_unit`. Its filename must match the app ID; its unit must be exactly
`enzui-agent-APP_ID.service`. No shell command, model-supplied arguments or secrets
belong in a manifest. Package removal removes both files. Catalog discovery starts
no app and advertises the four existing progressive MCP tools only.

The broker loads bounded, non-symlink, non-writable-by-others manifests from trusted
installation directories. It provisions a per-user app credential privately under
its state directory: `apps/APP_ID.credential.json`. Credentials already revoked are
never automatically re-enrolled. Installed presence is persisted separately from
credential revocation, so uninstall disables an identity while a reinstall can
reuse an unrevoked enrollment. Restrictive denies survive changes; changed or removed
contracts lose previous allow grants. Manifest schemas must match live registration
exactly; drift fails closed until package and runtime agree.

The catalog is reloaded only when a manifest file's stamp (device, inode, size,
times, mode, owner, link count) changes. A manifest that fails to load is skipped
without disabling the others, logged once per distinct stamp and error, and
otherwise retried every 60 seconds (its failure may lie in the store or credential
file). Async handlers read a published snapshot, so a reload never stalls them.
A credential still linked by a temporary file of an interrupted credential write
(`.NAME.PID.tmp`, same inode) has that link removed when it is read.

On a call: validate the installed schema and caller policy first, then activate its
fixed user unit with `systemctl --user start --no-block`, wait for authenticated
registration, revalidate authorization, and dispatch. Single-use permission is
consumed only at dispatch. Concurrent cold calls share a bounded activation lock;
a failed activation does not send arguments to another service or open a GUI.
Removing/changing a manifest disconnects stale registration and cancels its work.
Reconciliation runs periodically and before discovery/dispatch; invalid replacements
are unavailable. A broker restart also reconciles previously installed identities.

## Developer contract

Use the same domain model, command handlers and typed function registry for GUI and
background operation. The framework should generate a static catalog from that
registry and provide a background runtime entry point. Developers do not need a
separate persistent daemon or a second implementation of each function.

A background worker starts with `--agent-background`, without initializing graphics,
opening a display connection, or creating a window. It reads its credential from
`ENZUI_APP_CREDENTIAL` (unit path `%S/enzui/apps/APP_ID.credential.json`) and socket
from `ENZUI_CENTER_SOCKET` (`%t/enzui/center.sock`). Units start on demand, never at
login simply because an app is installed. Idle exit applies only without a window,
active invocation or app-owned work. Broker EOF cancels background work; an existing
GUI may remain open and reconnect. GUI launching and background activation must
converge on one app instance using the framework's single-instance bridge.

Use user units to escape the broker's read-only sandbox into the app's own declared
sandbox. Do not weaken the broker unit to let a child inherit writable home access.
The package supplies the app's filesystem/network/device restrictions.

## Flatpak apps

The packaged broker also reads the system Flatpak installation
(`/var/lib/flatpak/app`): an app deployed there that ships
`/app/share/enzui/agent-apps/APP_ID.json` is admitted like a package, under the
app ID of its deploy directory (the manifest must name the same app). It starts
through `enzui-agent-flatpak@APP_ID.service`, which runs
`flatpak run APP_ID --agent-background` in the app's own sandbox, so the
manifest's `activation_unit` is not used. A natively installed app of the same
ID takes precedence. The sandbox needs the broker socket and the app's own
credential, and nothing else of the broker's:

```
--filesystem=xdg-run/enzui:ro
--filesystem=~/.local/state/enzui/apps/APP_ID.credential.json:ro
```

The framework finds that credential at its host path inside the sandbox. A
desktop D-Bus activation file in the app must not name a `SystemdService`:
Flatpak exports it with `flatpak run` as its command.

## Review before external effects

Sending mail, publishing or submitting a purchase normally uses a review capability,
for example `mail.prepare_send`. It prepares a draft and presents the app's real
compose window. It does **not** send. A physical user action performs the final send;
the agent cannot set an `approved` argument or reuse a review token to submit it.

Descriptors participating in review declare required capability `ui.user_review`.
The broker defaults to rejecting external-side-effect functions without this
contract. Trusted owner configuration may explicitly permit automation; normal
agent credentials cannot alter that policy. Authenticated control requests
`GetInteractionPolicy` / `SetInteractionPolicy {require_user_review}` expose the
persistent setting, default true. `ListInstalledApps` gives the trusted Settings
UI installed IDs, names, connection state and activation unit, without starting
them. CLI equivalents are `installed-apps` and `interaction-policy
--require-user-review true|false`. Generic broker consent authorizes access
and is distinct from approving the draft's actual contents. Persistent access grants
never remove the app's mandatory final review. SDK/app enforcement must ensure draft
content/recipients are frozen for review, edits invalidate any approval, replay and
cancellation are safe, and no send capability bypasses this rule by default.

Return a bounded draft/review handle and `awaiting_user` after presenting a window,
then use a separate read/status capability to observe outcome. Avoid keeping an MCP
call waiting indefinitely for a person. Review handles are per account and bound to
the exact draft revision; they are not authorization secrets an agent may submit.
App/window presentation uses the normal trusted shell activation path, rather than
an unrestricted broker command-execution or global-input API.

## Coordination and qualification

Framework owns generated manifests, shared headless runtime, single-instance routing,
user-review helpers and app adoption. Shell owns Settings background mode, installed
unit/environment/presentation, cancellation and user policy controls. MCP Center owns
catalog/enrollment, authorization before activation, contract validation, removal,
resource bounds and existing authenticated IPC. Production Settings/Mail adoption
requires those producers; broker fixtures do not establish production mail sending.

Primary lifecycle references:

- [D-Bus service activation](https://dbus.freedesktop.org/doc/dbus-specification.html)
- [Desktop application activation](https://specifications.freedesktop.org/desktop-entry/latest/dbus.html)
- [Sandbox background permission](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Background.html)

## Installed service confinement

The broker user unit enables `--sandbox-filesystem`: Linux Landlock ABI 3 or
newer confines filesystem mutations to its private state and runtime directories.
`/dev/null` is the sole additional writable sink, for child standard streams.
The policy is applied before Tokio creates threads and is inherited by spawned
helpers. Startup fails closed if confinement cannot be enforced. Ordinary file
reads and Unix IPC keep normal UID permissions; this is not app credential
isolation or a network sandbox.

Systemd mount sandboxing in an unprivileged user unit remaps root-owned files to
UID 65534. That prevents distinguishing trusted package manifests from other
owners. The unit therefore uses Landlock instead of `ProtectSystem`,
`ProtectHome` and `PrivateTmp`; ownership checks remain strict. Independently
started app units need their own sandbox and do not inherit broker confinement.

References: [Linux Landlock](https://docs.kernel.org/userspace-api/landlock.html)
and [systemd user namespace behavior](https://github.com/systemd/systemd/blob/main/man/systemd.exec.xml).
