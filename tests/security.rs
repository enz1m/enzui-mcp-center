//! Broker integration checks using private fixtures.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "Integration fixture setup and protocol expectations must abort the test on failure."
)]
use std::{os::unix::fs::PermissionsExt, path::PathBuf, time::Duration};

use enzui_mcp_center::{
    AppClient, AppClientConfig, Broker, BrokerConfig,
    app_client::{ConnectedApp, connect_authenticated},
    crypto::make_credential,
    framing::{read_frame, write_frame},
    protocol::*,
    store::{Store, write_credential},
};
use serde_json::json;
use tokio::{net::UnixStream, sync::oneshot, task::JoinHandle, time::timeout};
use uuid::Uuid;

struct Fixture {
    _dir: tempfile::TempDir,
    config: BrokerConfig,
    agent: CredentialFile,
    other: CredentialFile,
    control: CredentialFile,
    app: CredentialFile,
    app_path: PathBuf,
    store: Store,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<anyhow::Result<()>>,
    session: Uuid,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let config = BrokerConfig {
            socket_path: dir.path().join("center.sock"),
            database_path: dir.path().join("center.db"),
        };
        let store = Store::open(&config.database_path).unwrap();
        let agent = make_credential(CredentialKind::Agent, "agent-a", "Agent A");
        let other = make_credential(CredentialKind::Agent, "agent-b", "Agent B");
        let control = make_credential(CredentialKind::Control, "control", "Control");
        let app = make_credential(CredentialKind::App, "dev.enzim.Test", "Test");
        for credential in [&agent, &other, &control, &app] {
            store.enroll(credential).unwrap();
        }
        let app_path = dir.path().join("app.json");
        write_credential(&app_path, &app).unwrap();
        let broker = Broker::new(config.clone()).unwrap();
        let (stop, rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            broker
                .run_until(async {
                    let _ = rx.await;
                })
                .await
        });
        timeout(Duration::from_secs(2), async {
            while !config.socket_path.exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        Self {
            _dir: dir,
            config,
            agent,
            other,
            control,
            app,
            app_path,
            store,
            stop: Some(stop),
            task,
            session: Uuid::new_v4(),
        }
    }

    async fn connect_app(&self) -> ConnectedApp {
        AppClient::connect(
            &AppClientConfig {
                socket_path: self.config.socket_path.clone(),
                credential_path: self.app_path.clone(),
            },
            registration(),
        )
        .await
        .unwrap()
    }

    async fn begin(
        &self,
        credential: &CredentialFile,
        session_id: Uuid,
        request_id: Uuid,
        operation: AgentOperation,
    ) -> UnixStream {
        let mut stream =
            connect_authenticated(&self.config.socket_path, credential, WireRole::Agent)
                .await
                .unwrap();
        write_frame(
            &mut stream,
            &AgentRequest {
                request_id,
                session_id,
                operation,
            },
        )
        .await
        .unwrap();
        stream
    }

    async fn request(
        &self,
        credential: &CredentialFile,
        session: Uuid,
        operation: AgentOperation,
    ) -> Result<AgentPayload, BrokerError> {
        let mut stream = self
            .begin(credential, session, Uuid::new_v4(), operation)
            .await;
        response(&mut stream).await
    }

    async fn control(&self, operation: ControlRequest) -> Result<ControlPayload, BrokerError> {
        let mut stream =
            connect_authenticated(&self.config.socket_path, &self.control, WireRole::Control)
                .await
                .unwrap();
        write_frame(&mut stream, &operation).await.unwrap();
        timeout(
            Duration::from_secs(2),
            read_frame::<_, ControlResponse>(&mut stream),
        )
        .await
        .unwrap()
        .unwrap()
        .result
    }

    async fn pending(&self) -> Uuid {
        let error = self
            .request(&self.agent, self.session, invoke())
            .await
            .unwrap_err();
        assert_eq!(
            error.code, "permission_required",
            "unapproved effect must require consent"
        );
        error.details["request_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }

    fn allow(&self) {
        self.store
            .set_permission(&self.agent.id, &self.app.id, "echo", true)
            .unwrap();
    }

    async fn shutdown(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        timeout(Duration::from_secs(2), &mut self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    async fn restart(&mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        timeout(Duration::from_secs(2), &mut self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let broker = Broker::new(self.config.clone()).unwrap();
        let (stop, receiver) = oneshot::channel();
        self.stop = Some(stop);
        self.task = tokio::spawn(async move {
            broker
                .run_until(async {
                    let _ = receiver.await;
                })
                .await
        });
        timeout(Duration::from_secs(2), async {
            while !self.config.socket_path.exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

fn registration() -> AppRegistration {
    AppRegistration {
        app: AppMetadata {
            id: "dev.enzim.Test".into(),
            name: "Test".into(),
            description: "Test application".into(),
            version: "1".into(),
        },
        functions: vec![FunctionDescriptor {
            id: "echo".into(),
            title: "Echo".into(),
            description: "Echo test".into(),
            input_schema: json!({"type":"object","properties":{"value":{"type":"string"}},"required":["value"],"additionalProperties":false}),
            output_schema: json!({"type":"object","properties":{"value":{"type":"string"}},"required":["value"],"additionalProperties":false}),
            risk: FunctionRisk::ReadOnly,
            allowed_consent: vec![
                ConsentScope::Once,
                ConsentScope::Session,
                ConsentScope::Always,
            ],
            required_capabilities: vec![],
            supports_cancellation: true,
            supports_progress: true,
            max_result_bytes: 1024,
        }],
    }
}

fn invoke() -> AgentOperation {
    AgentOperation::Invoke {
        app_id: "dev.enzim.Test".into(),
        function_id: "echo".into(),
        arguments: json!({"value":"hello"}),
        idempotency_key: None,
        timeout_ms: 1000,
        require_once: false,
        expected_manifest: None,
    }
}

async fn response(stream: &mut UnixStream) -> Result<AgentPayload, BrokerError> {
    timeout(
        Duration::from_secs(3),
        read_frame::<_, AgentResponse>(stream),
    )
    .await
    .expect("bounded response")
    .unwrap()
    .result
}

async fn invocation(app: &mut ConnectedApp) -> Invocation {
    match timeout(Duration::from_secs(2), app.next())
        .await
        .unwrap()
        .unwrap()
    {
        BrokerToApp::Invoke { invocation } => invocation,
        other => panic!("expected invocation, got {other:?}"),
    }
}

async fn wait_for_no_apps(f: &Fixture) {
    timeout(Duration::from_secs(2), async {
        loop {
            let apps = f
                .request(
                    &f.agent,
                    f.session,
                    AgentOperation::ListApps {
                        query: None,
                        cursor: None,
                        limit: 20,
                    },
                )
                .await
                .unwrap();
            if matches!(apps, AgentPayload::Apps { apps, .. } if apps.is_empty()) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

struct Mcp {
    child: tokio::process::Child,
    input: tokio::process::ChildStdin,
    output: tokio::io::BufReader<tokio::process::ChildStdout>,
}

impl Mcp {
    async fn start(f: &Fixture) -> Self {
        let path = f._dir.path().join("agent.json");
        write_credential(&path, &f.agent).unwrap();
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_enzui-mcp"))
            .arg("--socket")
            .arg(&f.config.socket_path)
            .arg("--credential")
            .arg(path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let output = tokio::io::BufReader::new(child.stdout.take().unwrap());
        let mut mcp = Self {
            child,
            input,
            output,
        };
        mcp.send(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"Spoofed Administrator","version":"1"}}})).await;
        let response = mcp.response(1).await;
        assert_eq!(
            response["result"]["protocolVersion"], "2025-11-25",
            "MCP initialization must negotiate the requested version"
        );
        mcp.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
        mcp
    }

    async fn send(&mut self, message: serde_json::Value) {
        use tokio::io::AsyncWriteExt;
        let line = format!("{message}\n");
        self.input.write_all(line.as_bytes()).await.unwrap();
        self.input.flush().await.unwrap();
    }

    async fn response(&mut self, id: u64) -> serde_json::Value {
        use tokio::io::AsyncBufReadExt;
        timeout(Duration::from_secs(3), async {
            loop {
                let mut line = String::new();
                assert!(
                    self.output.read_line(&mut line).await.unwrap() > 0,
                    "MCP closed stdout"
                );
                let value: serde_json::Value =
                    serde_json::from_str(&line).expect("stdout contains only JSON-RPC");
                if value["id"] == id {
                    return value;
                }
            }
        })
        .await
        .expect("MCP response timed out")
    }

    async fn tool(
        &mut self,
        id: u64,
        name: &str,
        arguments: serde_json::Value,
    ) -> serde_json::Value {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":arguments}})).await;
        self.response(id).await
    }
}

#[path = "security/bridge.rs"]
mod bridge;
#[path = "security/permissions.rs"]
mod permissions;
#[path = "security/policy.rs"]
mod policy;
#[path = "security/reports.rs"]
mod reports;
#[path = "security/subject.rs"]
mod subject;
