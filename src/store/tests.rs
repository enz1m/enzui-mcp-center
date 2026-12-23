use super::*;
use crate::crypto::make_credential;
use std::os::unix::fs::PermissionsExt;

#[test]
fn rejects_credentials_readable_by_other_users() {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = directory.path().join("agent.json");
    let credential = make_credential(CredentialKind::Agent, "agent-a", "Agent A");
    write_credential(&path, &credential).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_credential(&path, CredentialKind::Agent).is_err());
}

#[test]
fn credential_left_linked_by_an_interrupted_write_is_recovered() {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = directory.path().join("app.credential.json");
    let credential = make_credential(CredentialKind::App, "app", "App");
    write_credential(&path, &credential).unwrap();
    // Both names survive an interrupted publish between link and unlink.
    let leftover = directory.path().join(".app.credential.json.4242.tmp");
    std::fs::hard_link(&path, &leftover).unwrap();
    let unrelated = directory.path().join(".app.credential.json.99.tmp");
    std::fs::write(&unrelated, b"other").unwrap();
    let foreign = directory.path().join(".app.credential.json.x.tmp");
    std::fs::hard_link(&path, &foreign).unwrap();
    assert!(read_credential(&path, CredentialKind::App).is_err());
    assert!(!leftover.exists());
    std::fs::remove_file(&foreign).unwrap();
    assert_eq!(
        read_credential(&path, CredentialKind::App).unwrap(),
        credential
    );
    assert!(unrelated.exists());
    assert_eq!(path.metadata().unwrap().nlink(), 1);
}

#[test]
fn private_files_reject_symlinks_hardlinks_nonregular_and_oversized_credentials() {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = directory.path().join("agent.json");
    let alias = directory.path().join("alias");
    let credential = make_credential(CredentialKind::Agent, "agent", "Agent");
    write_credential(&path, &credential).unwrap();
    std::os::unix::fs::symlink(&path, &alias).unwrap();
    assert!(read_credential(&alias, CredentialKind::Agent).is_err());
    assert!(Store::open(&alias).is_err());
    assert_eq!(
        read_credential(&path, CredentialKind::Agent).unwrap(),
        credential
    );
    std::fs::remove_file(&alias).unwrap();
    std::fs::hard_link(&path, &alias).unwrap();
    assert!(read_credential(&path, CredentialKind::Agent).is_err());
    std::fs::remove_file(&alias).unwrap();
    assert!(read_credential(directory.path(), CredentialKind::Agent).is_err());
    std::fs::write(&path, vec![b' '; 4097]).unwrap();
    assert!(read_credential(&path, CredentialKind::Agent).is_err());
    std::fs::write(&path, b"{\"kind\":\"S3CR3T\"}").unwrap();
    assert!(
        !format!(
            "{:#}",
            read_credential(&path, CredentialKind::Agent).unwrap_err()
        )
        .contains("S3CR3T")
    );
}

#[test]
fn audit_expiry_does_not_expire_credentials_permissions_or_contracts() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = dir.path().join("db");
    {
        let store = Store::open(&path).unwrap();
        let credential = make_credential(CredentialKind::Agent, "agent", "Agent");
        store.enroll(&credential).unwrap();
        store
            .observe_contracts(
                "app",
                &[Contract {
                    function_id: "function".into(),
                    digest: "digest".into(),
                    required: None,
                }],
            )
            .unwrap();
        store
            .set_permission("agent", "app", "function", true)
            .unwrap();
        let old = now_unix_ms().saturating_sub(AUDIT_RETENTION_MS + 1);
        store
            .lock()
            .unwrap()
            .execute("UPDATE permissions SET updated_unix_ms=?1", [old])
            .unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO audit(request_id,created_unix_ms,agent_id,app_id,function_id,outcome)
             VALUES(NULL,?1,'agent','app','function','completed')",
                [old],
            )
            .unwrap();
    }
    let reopened = Store::open(&path).unwrap();
    assert!(
        reopened
            .credential("agent", WireRole::Agent)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        reopened
            .persistent_permission("agent", "app", "function")
            .unwrap(),
        Some(true)
    );
    let contracts: u64 = reopened
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM function_contracts", [], |row| {
            row.get(0)
        })
        .unwrap();
    let audit: u64 = reopened
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM audit", [], |row| row.get(0))
        .unwrap();
    assert_eq!(contracts, 1);
    assert_eq!(audit, 0);
}
