//! Broker integration checks using private fixtures.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "Integration fixture setup and protocol expectations must abort the test on failure."
)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use enzui_mcp_center::app_client::connect_authenticated;
use enzui_mcp_center::crypto::make_credential;
use enzui_mcp_center::framing::{read_frame, write_frame};
use enzui_mcp_center::protocol::{
    AgentOperation, AgentPayload, AgentRequest, AgentResponse, AppMetadata, AppRegistration,
    BrokerToApp, ConsentDecision, ConsentScope, ControlRequest, ControlResponse, CredentialKind,
    FunctionDescriptor, FunctionRisk, InvocationEvent, WireRole,
};
use enzui_mcp_center::store::Store;
use enzui_mcp_center::{AppClient, AppClientConfig, Broker, BrokerConfig};
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
async fn permissioned_call_routes_to_registered_app() {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let database = directory.path().join("center.db");
    let socket = directory.path().join("center.sock");
    let agent = make_credential(CredentialKind::Agent, "agent-test", "Test Agent");
    let app_credential = make_credential(CredentialKind::App, "dev.enzim.Mail", "Mail");
    let control = make_credential(CredentialKind::Control, "control", "Control");
    let store = Store::open(&database).unwrap();
    store.enroll(&agent).unwrap();
    store.enroll(&app_credential).unwrap();
    store.enroll(&control).unwrap();
    drop(store);

    let broker = Broker::new(BrokerConfig {
        socket_path: socket.clone(),
        database_path: database,
    })
    .unwrap();
    let (shutdown_sender, shutdown_receiver) = tokio::sync::oneshot::channel();
    let broker_task = tokio::spawn(async move {
        broker
            .run_until(async {
                let _ = shutdown_receiver.await;
            })
            .await
    });
    wait_for_socket(&socket).await;

    let app_path = directory.path().join("app.json");
    enzui_mcp_center::store::write_credential(&app_path, &app_credential).unwrap();
    let mut connected_app = AppClient::connect(
        &AppClientConfig {
            socket_path: socket.clone(),
            credential_path: app_path,
        },
        registration(),
    )
    .await
    .unwrap();

    let session_id = Uuid::new_v4();
    let apps = agent_request(
        &socket,
        &agent,
        session_id,
        AgentOperation::ListApps {
            query: None,
            cursor: None,
            limit: 20,
        },
    )
    .await
    .unwrap();
    let AgentPayload::Apps { apps, .. } = apps else {
        panic!("unexpected app list response");
    };
    assert_eq!(apps[0].id, "dev.enzim.Mail");

    let denied = agent_request(&socket, &agent, session_id, invoke_operation())
        .await
        .unwrap_err();
    assert_eq!(denied.code, "permission_required");
    let request_id = denied.details["request_id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();

    let response = control_request(
        &socket,
        &control,
        ControlRequest::Decide {
            request_id,
            decision: ConsentDecision::Once,
        },
    )
    .await;
    assert!(response.result.is_ok());

    let app_task = tokio::spawn(async move {
        let BrokerToApp::Invoke { invocation } = connected_app.next().await.unwrap() else {
            panic!("expected invocation");
        };
        assert_eq!(invocation.caller.credential_id, "agent-test");
        connected_app
            .send_event(InvocationEvent::Completed {
                invocation_id: invocation.invocation_id,
                result: json!({ "emails": [{ "id": "message-1" }] }),
            })
            .await
            .unwrap();
    });
    let result = agent_request(&socket, &agent, session_id, invoke_operation())
        .await
        .unwrap();
    let AgentPayload::Invocation { result, .. } = result else {
        panic!("unexpected invocation response");
    };
    assert_eq!(result["emails"][0]["id"], "message-1");
    app_task.await.unwrap();

    shutdown_sender.send(()).unwrap();
    broker_task.await.unwrap().unwrap();
}

fn registration() -> AppRegistration {
    AppRegistration {
        app: AppMetadata {
            id: "dev.enzim.Mail".to_owned(),
            name: "Mail".to_owned(),
            description: "Test mail client".to_owned(),
            version: "1.0.0".to_owned(),
        },
        functions: vec![FunctionDescriptor {
            id: "list_emails".to_owned(),
            title: "List emails".to_owned(),
            description: "Lists bounded email summaries".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 20 } },
                "required": ["limit"],
                "additionalProperties": false
            }),
            output_schema: json!({
                "type": "object",
                "properties": {
                    "emails": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": { "id": { "type": "string" } },
                            "required": ["id"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["emails"],
                "additionalProperties": false
            }),
            risk: FunctionRisk::SensitiveRead,
            allowed_consent: vec![
                ConsentScope::Once,
                ConsentScope::Session,
                ConsentScope::Always,
            ],
            required_capabilities: Vec::new(),
            supports_cancellation: true,
            supports_progress: false,
            max_result_bytes: 4096,
        }],
    }
}

fn invoke_operation() -> AgentOperation {
    AgentOperation::Invoke {
        app_id: "dev.enzim.Mail".to_owned(),
        function_id: "list_emails".to_owned(),
        arguments: json!({ "limit": 10 }),
        idempotency_key: None,
        timeout_ms: 5000,
        require_once: false,
        expected_manifest: None,
    }
}

async fn agent_request(
    socket: &Path,
    credential: &enzui_mcp_center::CredentialFile,
    session_id: Uuid,
    operation: AgentOperation,
) -> Result<AgentPayload, enzui_mcp_center::BrokerError> {
    let mut stream = connect_authenticated(socket, credential, WireRole::Agent)
        .await
        .unwrap();
    let request_id = Uuid::new_v4();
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
    let response: AgentResponse = read_frame(&mut stream).await.unwrap();
    assert_eq!(
        response.request_id, request_id,
        "broker reply must bind the original request"
    );
    response.result
}

async fn control_request(
    socket: &Path,
    credential: &enzui_mcp_center::CredentialFile,
    request: ControlRequest,
) -> ControlResponse {
    let mut stream = connect_authenticated(socket, credential, WireRole::Control)
        .await
        .unwrap();
    write_frame(&mut stream, &request).await.unwrap();
    read_frame(&mut stream).await.unwrap()
}

async fn wait_for_socket(path: &Path) {
    for _ in 0..100 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("broker socket did not appear");
}
