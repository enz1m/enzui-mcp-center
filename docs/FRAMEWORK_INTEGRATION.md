# Framework integration

The broker serves authenticated center protocol v2 and the negotiated v3
commit-report extension. Compatible applications register typed capabilities
through the framework's central connector. Older unauthenticated clients fail
closed. See [IPC_PROTOCOL.md](IPC_PROTOCOL.md) for the transcript and wire format.

Applications must route inbound calls through their normal update/runtime work,
report terminal outcomes once and honor cancellation and disconnects. Keep broker
credentials outside model-readable directories. Function declarations and MCP
annotations never grant permission; the broker authorizes every invocation.

The desktop supplies a trusted graphical consent presenter; CLI approval is also
supported. Installed catalog and background activation use the contracts in
[INSTALLED_APPS.md](INSTALLED_APPS.md).

The Cargo suite checks the broker and its client protocol using isolated fixtures.
A separately built framework application must also be checked for discovery,
consent, invocation, cancellation, reconnect/revocation and actual runtime updates
before claiming integration compatibility. GUI and installed-session behavior are
separate from broker unit tests.
