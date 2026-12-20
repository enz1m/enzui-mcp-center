//! Broker integration checks using private fixtures.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "Integration fixture setup and protocol expectations must abort the test on failure."
)]
use enzui_mcp_center::{
    AppClient, AppClientConfig, Broker, BrokerConfig,
    app_client::connect_authenticated,
    crypto::make_credential,
    framing::{read_frame, write_frame},
    installed::InstalledManifest,
    protocol::*,
    store::Store,
};
use serde_json::json;
use std::{os::unix::fs::PermissionsExt, path::Path, time::Duration};
use tokio::sync::oneshot;
use uuid::Uuid;

fn registration() -> AppRegistration {
    serde_json::from_value(json!({"app":{"id":"dev.enzim.Lifecycle","name":"Lifecycle","description":"Fixture","version":"1"},"functions":[{"id":"read","title":"Read","description":"Reads fixture data","input_schema":{"type":"object","properties":{},"additionalProperties":false},"output_schema":{"type":"object"},"risk":"read_only","allowed_consent":["once","session","always"]}]})).unwrap()
}
fn write_manifest(path: &Path, registration: AppRegistration) {
    let m = InstalledManifest {
        schema: 1,
        activation_unit: "enzui-agent-dev.enzim.Lifecycle.service".into(),
        registration,
    };
    std::fs::write(path, serde_json::to_vec(&m).unwrap()).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}
async fn request(
    socket: &Path,
    agent: &CredentialFile,
    op: AgentOperation,
) -> Result<AgentPayload, BrokerError> {
    let mut stream = connect_authenticated(socket, agent, WireRole::Agent)
        .await
        .unwrap();
    write_frame(
        &mut stream,
        &AgentRequest {
            request_id: Uuid::new_v4(),
            session_id: Uuid::nil(),
            operation: op,
        },
    )
    .await
    .unwrap();
    read_frame::<_, AgentResponse>(&mut stream)
        .await
        .unwrap()
        .result
}
async fn wait_socket(path: &Path) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !path.exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn offline_discovery_consent_drift_removal_and_reinstall() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let manifests = dir.path().join("manifests");
    std::fs::create_dir(&manifests).unwrap();
    let manifest = manifests.join("dev.enzim.Lifecycle.json");
    write_manifest(&manifest, registration());
    let database = dir.path().join("center.db");
    let socket = dir.path().join("center.sock");
    let store = Store::open(&database).unwrap();
    let agent = make_credential(CredentialKind::Agent, "agent-test", "Agent");
    store.enroll(&agent).unwrap();
    let broker = Broker::new(BrokerConfig {
        socket_path: socket.clone(),
        database_path: database.clone(),
    })
    .unwrap()
    .with_installed_apps(vec![manifests.clone()])
    .unwrap();
    let credential_path = dir.path().join("apps/dev.enzim.Lifecycle.credential.json");
    let original = std::fs::read(&credential_path).unwrap();
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        broker
            .run_until(async {
                let _ = rx.await;
            })
            .await
    });
    wait_socket(&socket).await;
    let apps = request(
        &socket,
        &agent,
        AgentOperation::ListApps {
            query: None,
            cursor: None,
            limit: 20,
        },
    )
    .await
    .unwrap();
    assert!(matches!(apps, AgentPayload::Apps { apps, .. } if apps.len()==1));
    let AgentPayload::Function {
        manifest: inspected,
        ..
    } = request(
        &socket,
        &agent,
        AgentOperation::InspectFunction {
            app_id: "dev.enzim.Lifecycle".into(),
            function_id: "read".into(),
        },
    )
    .await
    .unwrap()
    else {
        panic!("expected the inspected function");
    };
    let call = |digest| AgentOperation::Invoke {
        app_id: "dev.enzim.Lifecycle".into(),
        function_id: "read".into(),
        arguments: json!({}),
        idempotency_key: None,
        timeout_ms: 1000,
        require_once: false,
        expected_manifest: Some(digest),
    };
    assert_eq!(
        request(&socket, &agent, call(inspected.clone()))
            .await
            .unwrap_err()
            .code,
        "permission_required"
    );
    let mut changed = registration();
    changed.functions[0].description = "A revised description".into();
    write_manifest(&manifest, changed);
    assert_eq!(
        request(&socket, &agent, call(inspected))
            .await
            .unwrap_err()
            .code,
        "manifest_changed"
    );
    write_manifest(&manifest, registration());
    let mut wrong = registration();
    wrong.functions[0].description = "Drift".into();
    assert!(
        AppClient::connect(
            &AppClientConfig {
                socket_path: socket.clone(),
                credential_path: credential_path.clone()
            },
            wrong
        )
        .await
        .is_err()
    );
    let _app = AppClient::connect(
        &AppClientConfig {
            socket_path: socket.clone(),
            credential_path: credential_path.clone(),
        },
        registration(),
    )
    .await
    .unwrap();
    store
        .set_permission("agent-test", "dev.enzim.Lifecycle", "read", true)
        .unwrap();
    std::fs::remove_file(&manifest).unwrap();
    // Revocation must reach a connected app without another discovery request.
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while store.installed_app_enabled("dev.enzim.Lifecycle").unwrap() != Some(false) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        matches!(request(&socket, &agent, AgentOperation::ListApps { query:None,cursor:None,limit:20 }).await.unwrap(),AgentPayload::Apps { apps,.. } if apps.is_empty())
    );
    assert_eq!(
        store.installed_app_enabled("dev.enzim.Lifecycle").unwrap(),
        Some(false)
    );
    assert!(
        store
            .persistent_permission("agent-test", "dev.enzim.Lifecycle", "read")
            .unwrap()
            .is_none()
    );
    write_manifest(&manifest, registration());
    assert!(
        matches!(request(&socket, &agent, AgentOperation::ListApps { query:None,cursor:None,limit:20 }).await.unwrap(),AgentPayload::Apps { apps,.. } if apps.len()==1)
    );
    assert_eq!(std::fs::read(&credential_path).unwrap(), original);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    // Removal while broker is stopped must disable stale identities on its next startup.
    std::fs::remove_file(&manifest).unwrap();
    let _broker = Broker::new(BrokerConfig {
        socket_path: socket,
        database_path: database,
    })
    .unwrap()
    .with_installed_apps(vec![manifests])
    .unwrap();
    assert_eq!(
        store.installed_app_enabled("dev.enzim.Lifecycle").unwrap(),
        Some(false)
    );
}

#[test]
fn manifests_reject_symlinks_writable_files_wrong_names_and_revoked_reenrollment() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("dev.enzim.Lifecycle.json");
    write_manifest(&path, registration());
    assert!(enzui_mcp_center::installed::read_manifest(&path).is_ok());
    let alias = dir.path().join("alias.json");
    std::os::unix::fs::symlink(&path, &alias).unwrap();
    assert!(enzui_mcp_center::installed::read_manifest(&alias).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(enzui_mcp_center::installed::read_manifest(&path).is_err());
    write_manifest(&path, registration());
    let other = dir.path().join("other.json");
    std::fs::copy(&path, &other).unwrap();
    assert!(enzui_mcp_center::installed::read_manifest(&other).is_err());
    std::fs::remove_file(other).unwrap();
    std::fs::remove_file(&alias).unwrap();
    let database = dir.path().join("center.db");
    let config = BrokerConfig {
        socket_path: dir.path().join("center.sock"),
        database_path: database.clone(),
    };
    let _broker = Broker::new(config.clone())
        .unwrap()
        .with_installed_apps(vec![dir.path().into()])
        .unwrap();
    Store::open(&database)
        .unwrap()
        .revoke_credential("dev.enzim.Lifecycle")
        .unwrap();
    // Alias makes the catalog invalid; remove it before testing the enrollment rule.

    let _broker = Broker::new(config)
        .unwrap()
        .with_installed_apps(vec![dir.path().into()])
        .unwrap();
    assert!(
        Store::open(&database)
            .unwrap()
            .credential("dev.enzim.Lifecycle", WireRole::App)
            .unwrap()
            .is_none()
    );
}
