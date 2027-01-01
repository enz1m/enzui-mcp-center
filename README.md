# enzUI MCP Center

A per-user Linux capability broker for enzUI applications and AI harnesses.
`enzui-center` manages authenticated app registration, permissions, and activity;
`enzui-mcp` exposes a small MCP stdio interface to one enrolled harness.

<p align="center">
  <a href="docs/screenshots/approval.webp"><img src="docs/screenshots/approval.webp" width="480" alt="A prompt asking whether the Assistant may read calendar events, with Deny and Allow once"></a>
  <br><sub>Approving a harness's call to an app function</sub>
</p>

## MCP interface

Only four tools are advertised: `enzui_apps`, `enzui_functions`, `enzui_function`,
and `enzui_call`. Agents discover app functions progressively instead of loading
an entire app API into every session. Calls require broker authorization.

The local Unix protocol uses same-UID checks, mutual challenge-response
authentication, private sockets, bounded frames, and schema validation. Clients
can negotiate [version 3 commit reports](docs/IPC_PROTOCOL.md). Authorization
uses the enrolled credential. Activity history stores invocation metadata.

## Development

```sh
cargo build --release --locked
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features --locked
```

Requires Linux and Rust 1.95 or newer. `examples/mock_mail_app.rs` is a minimal
broker client for development. Protocol, policy and persistence tests run against
private sockets and temporary state; they do not enroll identities in your normal
session. Framework compatibility is described in
[FRAMEWORK_INTEGRATION.md](docs/FRAMEWORK_INTEGRATION.md).

`packaging/` provides a systemd user unit and Arch payload recipe. Building the
binaries does not install or enable the service. Do not bake app credentials,
agent credentials or a private broker database into a package.

The packaged user service provisions `dev.enzim.Assistant` as
`agents/dev.enzim.Assistant.credential.json` beside the broker database. It
publishes the active enrollment from the database at startup when the file is
missing and respects previous revocation.

## Enroll an agent or app

Each harness installation needs a distinct credential, stored outside directories
that the model can browse:

```sh
enzui-center enroll agent --id my-harness --name "My harness" --output /private/path/harness.credential.json
enzui-mcp --credential /private/path/harness.credential.json
```

An app uses its own separately enrolled credential:

```sh
enzui-center enroll app --id dev.enzim.Mail --name Mail --output /private/path/mail.credential.json
```

These are CLI examples, not automatically provisioned identities. Keep control
credentials out of app and harness sandboxes. Revoke an identity using
`enzui-center revoke-credential ID`.

## Permissions and activity

Unapproved calls fail closed and create a pending request:

```sh
enzui-center permissions pending
enzui-center permissions decide REQUEST_ID once
enzui-center credentials
enzui-center history list --limit 50
```

Consent supports once, session, persistent allow, deny, and persistent deny.
Permissions are enforced by the broker on each call. The desktop supplies a trusted graphical consent presenter; CLI approval is
also supported. Packages that ship an installed capability manifest remain
discoverable when closed; authorized
calls activate their matching systemd user unit. See
[installed app lifecycle](docs/INSTALLED_APPS.md).

## Documentation and license

- [SECURITY.md](SECURITY.md): deployment boundaries and same-UID limitations.
- [docs/IPC_PROTOCOL.md](docs/IPC_PROTOCOL.md): authentication and wire protocol.
- [docs/ACTIVITY_HISTORY.md](docs/ACTIVITY_HISTORY.md): settings and retention contract.

Original code is dual licensed under [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE). Dependencies retain their upstream notices.

## Community

Questions, ideas or something to show? Join the [enzimOS forum](https://forum.enzim.dev).
