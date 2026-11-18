//! Broker integration checks using private fixtures.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "Integration fixture setup and protocol expectations must abort the test on failure."
)]
use std::{os::unix::fs::PermissionsExt, path::Path, process::Command, time::Duration};

use enzui_mcp_center::{
    app_client::connect_authenticated,
    protocol::{CredentialKind, WireRole},
    store::read_credential,
};

fn cli(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_enzui-center"));
    command
        .arg("--database")
        .arg(root.join("db"))
        .arg("--control-credential")
        .arg(root.join("control.json"))
        .env_remove("XDG_RUNTIME_DIR");
    command
}

#[test]
fn enrollment_is_private_no_runtime_required_and_never_overwrites_files() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let init = cli(dir.path()).arg("init").output().unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let control =
        read_credential(&dir.path().join("control.json"), CredentialKind::Control).unwrap();
    assert!(
        cli(dir.path())
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );
    let path = dir.path().join("app.json");
    let enrolled = cli(dir.path())
        .args([
            "enroll",
            "app",
            "--id",
            "agent-app",
            "--name",
            "Test app",
            "--output",
        ])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        enrolled.status.success(),
        "{}",
        String::from_utf8_lossy(&enrolled.stderr)
    );
    let original = std::fs::read(&path).unwrap();
    assert!(
        !cli(dir.path())
            .args([
                "enroll",
                "app",
                "--id",
                "different",
                "--name",
                "Test",
                "--output"
            ])
            .arg(&path)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(std::fs::read(&path).unwrap(), original);
    let invalid_path = dir.path().join("invalid.json");
    assert!(
        !cli(dir.path())
            .args(["enroll", "app", "--name", "Missing ID", "--output"])
            .arg(&invalid_path)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!invalid_path.exists());
    // A mismatched control secret must fail at initialization, not leave a daemon
    // running with a control credential that can never authenticate.
    let mut invalid_control = control;
    invalid_control.secret = "00".repeat(32);
    std::fs::write(
        dir.path().join("control.json"),
        serde_json::to_vec(&invalid_control).unwrap(),
    )
    .unwrap();
    assert!(
        !cli(dir.path())
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[tokio::test]
async fn daemon_sigterm_removes_socket_and_cli_revocation_takes_effect() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let socket = dir.path().join("center.sock");
    assert!(
        cli(dir.path())
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );
    let path = dir.path().join("agent.json");
    assert!(
        cli(dir.path())
            .args([
                "enroll",
                "agent",
                "--id",
                "test-agent",
                "--name",
                "Test Agent",
                "--output"
            ])
            .arg(&path)
            .output()
            .unwrap()
            .status
            .success()
    );
    let mut command = tokio::process::Command::from(cli(dir.path()));
    let mut daemon = command
        .arg("--socket")
        .arg(&socket)
        .arg("run")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !socket.exists() {
            assert!(
                daemon.try_wait().unwrap().is_none(),
                "daemon exited before binding"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let credential = read_credential(&path, CredentialKind::Agent).unwrap();
    let _authenticated = connect_authenticated(&socket, &credential, WireRole::Agent)
        .await
        .unwrap();
    let credentials = cli(dir.path())
        .arg("--socket")
        .arg(&socket)
        .arg("credentials")
        .output()
        .unwrap();
    assert!(credentials.status.success());
    let credentials = String::from_utf8(credentials.stdout).unwrap();
    assert!(credentials.contains("test-agent"));
    assert!(!credentials.contains(&credential.secret));
    assert!(
        cli(dir.path())
            .arg("--socket")
            .arg(&socket)
            .args(["history", "list", "--limit", "10"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        !cli(dir.path())
            .arg("--socket")
            .arg(&socket)
            .args(["history", "clear"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        cli(dir.path())
            .arg("--socket")
            .arg(&socket)
            .args(["history", "clear", "--all"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let revoked = cli(dir.path())
        .arg("--socket")
        .arg(&socket)
        .args(["revoke-credential", "test-agent"])
        .output()
        .unwrap();
    assert!(
        revoked.status.success(),
        "{}",
        String::from_utf8_lossy(&revoked.stderr)
    );
    assert!(
        connect_authenticated(&socket, &credential, WireRole::Agent)
            .await
            .is_err()
    );
    let pid = daemon.id().unwrap().to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(3), daemon.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    assert!(!socket.exists());
}

#[tokio::test]
async fn mcp_rejects_oversized_input_and_redacts_initialization_errors() {
    use tokio::io::AsyncWriteExt;
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = dir.path().join("agent.json");
    let credential =
        enzui_mcp_center::crypto::make_credential(CredentialKind::Agent, "test", "Test");
    enzui_mcp_center::store::write_credential(&path, &credential).unwrap();
    let invalid_init = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"enzui_call\",\"arguments\":{\"S3CR3T\":\"private\"}}}\n".to_vec();
    for input in [
        invalid_init,
        vec![b'x'; enzui_mcp_center::stdio::MAX_MCP_MESSAGE_BYTES + 1],
    ] {
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_enzui-mcp"))
            .arg("--credential")
            .arg(&path)
            .arg("--socket")
            .arg(dir.path().join("unused.sock"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(3), stdin.write_all(&input))
            .await
            .unwrap();
        // Keep stdin open: exiting must come from rejection, not artificial EOF.
        let output = tokio::time::timeout(Duration::from_secs(3), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("MCP initialization failed"));
        assert!(!stderr.contains("S3CR3T"));
        assert!(!stderr.contains(&credential.secret));
        drop(stdin);
    }
}
