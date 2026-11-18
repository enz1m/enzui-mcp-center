use super::*;
use crate::crypto::make_credential;
use std::os::unix::fs::PermissionsExt;

fn commit_identity(agent: &str) -> CommitIdentity {
    CommitIdentity {
        invocation_id: uuid::Uuid::new_v4(),
        request_id: uuid::Uuid::new_v4(),
        agent_id: agent.into(),
        app_id: "app".into(),
        function_id: "write".into(),
        session_id: uuid::Uuid::new_v4(),
    }
}

#[test]
fn commit_reports_are_durable_deduplicated_scoped_and_preserve_terminal_result() {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = directory.path().join("center.db");
    let store = Store::open(&path).unwrap();
    let a = commit_identity("a");
    let b = commit_identity("b");
    assert!(store.persist_commit_report(&a, None).unwrap());
    assert!(!store.persist_commit_report(&a, None).unwrap());
    store
        .end_commit_report(a.invocation_id, AuditOutcome::Timeout)
        .unwrap();
    store
        .end_commit_report(a.invocation_id, AuditOutcome::Completed)
        .unwrap();
    assert!(
        store
            .persist_commit_report(&b, Some(AuditOutcome::Cancelled))
            .unwrap()
    );
    let mut collision = a.clone();
    collision.agent_id = "b".into();
    assert!(store.persist_commit_report(&collision, None).is_err());
    drop(store);
    let reopened = Store::open(&path).unwrap();
    let (rows, cursor) = reopened.list_commit_reports(Some("a"), None, 1).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(cursor.is_none());
    assert_eq!(rows[0].identity.invocation_id, a.invocation_id);
    assert_eq!(rows[0].terminal_outcome, Some(AuditOutcome::Timeout));
    let (all, cursor) = reopened.list_commit_reports(None, None, 1).unwrap();
    assert_eq!(all[0].identity.invocation_id, b.invocation_id);
    let (rest, last) = reopened.list_commit_reports(None, cursor, 1).unwrap();
    assert_eq!(rest[0].identity.invocation_id, a.invocation_id);
    assert!(last.is_none());
    assert!(reopened.list_commit_reports(None, None, 0).is_err());
    assert!(reopened.list_commit_reports(None, None, 101).is_err());
    assert!(
        reopened
            .list_commit_reports(None, Some(u64::MAX), 1)
            .is_err()
    );
    assert!(
        reopened
            .list_audit(None, 10, None, None, None, None)
            .unwrap()
            .0
            .is_empty()
    );
}

#[test]
fn real_transaction_failure_is_retryable_and_retention_failure_rolls_back_insert() {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let store = Store::open(&directory.path().join("center.db")).unwrap();
    let a = commit_identity("a");
    store.lock().unwrap().execute_batch(
        "CREATE TRIGGER fail_commit BEFORE INSERT ON commit_reports BEGIN SELECT RAISE(ABORT,'test write unavailable'); END;"
    ).unwrap();
    assert!(store.persist_commit_report(&a, None).is_err());
    assert!(
        store
            .list_commit_reports(None, None, 10)
            .unwrap()
            .0
            .is_empty()
    );
    store
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER fail_commit;")
        .unwrap();
    assert!(store.persist_commit_report(&a, None).unwrap());
    store.lock().unwrap().execute_batch(
        "UPDATE commit_reports SET reported_unix_ms=1;
         CREATE TRIGGER fail_prune BEFORE DELETE ON commit_reports BEGIN SELECT RAISE(ABORT,'test retention unavailable'); END;"
    ).unwrap();
    let b = commit_identity("b");
    assert!(store.persist_commit_report(&b, None).is_err());
    let count: u64 = store
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM commit_reports", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
    store
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER fail_prune;")
        .unwrap();
    assert!(store.persist_commit_report(&b, None).unwrap());
    assert_eq!(
        store.list_commit_reports(None, None, 10).unwrap().0.len(),
        1
    );
}

#[test]
fn commit_retention_is_bounded_while_running_and_contains_only_metadata() {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let store = Store::open(&directory.path().join("center.db")).unwrap();
    store.lock().unwrap().execute("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<10005)
        INSERT INTO commit_reports(invocation_id,request_id,agent_id,app_id,function_id,session_id,reported_unix_ms)
        SELECT 'fixture-'||x,'request','a','app','write','session',?1 FROM n", [now_unix_ms()]).unwrap();
    let a = commit_identity("a");
    assert!(store.persist_commit_report(&a, None).unwrap());
    let count: u64 = store
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM commit_reports", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, MAX_AUDIT_ROWS);
    let columns = store
        .lock()
        .unwrap()
        .prepare("PRAGMA table_info(commit_reports)")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        columns,
        [
            "id",
            "invocation_id",
            "request_id",
            "agent_id",
            "app_id",
            "function_id",
            "session_id",
            "reported_unix_ms",
            "terminal_outcome"
        ]
    );
}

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
    // A crash between link and unlink, by an earlier broker process.
    let leftover = directory.path().join(".app.credential.json.4242.tmp");
    std::fs::hard_link(&path, &leftover).unwrap();
    // Lookalikes that are not this credential's temporary stay untouched.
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
fn audit_retention_is_enforced_without_restarting_the_daemon() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let store = Store::open(&dir.path().join("db")).unwrap();
    store.lock().unwrap().execute("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<10005) INSERT INTO audit(created_unix_ms,agent_id,app_id,function_id,outcome) SELECT ?1,'a','b','c','completed' FROM n", [now_unix_ms()]).unwrap();
    store.audit(uuid::Uuid::new_v4(), "a", "b", "c", AuditOutcome::Completed);
    let count: usize = store
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM audit", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 10000);
}

#[test]
fn audit_listing_is_bounded_filterable_and_never_contains_payloads() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let store = Store::open(&dir.path().join("db")).unwrap();
    let agent = make_credential(CredentialKind::Agent, "agent", "Agent Name");
    let app = make_credential(CredentialKind::App, "app", "App Name");
    store.enroll(&agent).unwrap();
    store.enroll(&app).unwrap();
    let first = uuid::Uuid::new_v4();
    let second = uuid::Uuid::new_v4();
    store.audit(first, "agent", "app", "read", AuditOutcome::Dispatched);
    store.audit(first, "agent", "app", "read", AuditOutcome::Completed);
    store.audit(
        second,
        "agent",
        "app",
        "write",
        AuditOutcome::PermissionDenied,
    );

    let (first_page, cursor) = store.list_audit(None, 2, None, None, None, None).unwrap();
    assert_eq!(first_page.len(), 2);
    assert!(first_page[0].id > first_page[1].id);
    assert_eq!(first_page[0].agent_name.as_deref(), Some("Agent Name"));
    assert_eq!(first_page[0].app_name.as_deref(), Some("App Name"));
    let (second_page, next) = store.list_audit(cursor, 2, None, None, None, None).unwrap();
    assert_eq!(second_page.len(), 1);
    assert!(next.is_none());

    let (denied, _) = store
        .list_audit(
            None,
            10,
            Some("agent"),
            Some("app"),
            Some("write"),
            Some(AuditOutcome::PermissionDenied),
        )
        .unwrap();
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].request_id, Some(second));
    let encoded = serde_json::to_value(&denied[0]).unwrap();
    let object = encoded.as_object().unwrap();
    assert!(!object.contains_key("arguments"));
    assert!(!object.contains_key("result"));
    assert!(!object.contains_key("response"));
    let columns = {
        let connection = store.lock().unwrap();
        let mut statement = connection.prepare("PRAGMA table_info(audit)").unwrap();
        statement
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    assert_eq!(
        columns,
        [
            "id",
            "request_id",
            "created_unix_ms",
            "agent_id",
            "app_id",
            "function_id",
            "outcome"
        ]
    );
    assert!(store.list_audit(None, 0, None, None, None, None).is_err());
    assert!(
        store
            .list_audit(None, MAX_AUDIT_PAGE_SIZE + 1, None, None, None, None)
            .is_err()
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
            .observe_contracts("app", &[("function".into(), "digest".into())])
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

#[test]
fn old_audit_schema_is_migrated_without_losing_metadata() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = dir.path().join("db");
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_unix_ms INTEGER NOT NULL,
            agent_id TEXT NOT NULL,
            app_id TEXT NOT NULL,
            function_id TEXT NOT NULL,
            outcome TEXT NOT NULL
         );",
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO audit(created_unix_ms,agent_id,app_id,function_id,outcome)
         VALUES(?1,'agent','app','function','completed')",
            [now_unix_ms()],
        )
        .unwrap();
    drop(connection);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let store = Store::open(&path).unwrap();
    let (records, _) = store.list_audit(None, 10, None, None, None, None).unwrap();
    assert_eq!(records.len(), 1);
    assert!(records[0].request_id.is_none());
    assert_eq!(records[0].outcome, AuditOutcome::Completed);
}

#[test]
fn unchanged_contracts_preserve_allows_and_removed_names_do_not_accumulate() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let store = Store::open(&dir.path().join("db")).unwrap();
    let original = vec![("old".into(), "digest".into())];
    store.observe_contracts("app", &original).unwrap();
    store
        .set_permission("allow-agent", "app", "old", true)
        .unwrap();
    store
        .set_permission("deny-agent", "app", "old", false)
        .unwrap();
    store.observe_contracts("app", &original).unwrap();
    assert_eq!(
        store
            .persistent_permission("allow-agent", "app", "old")
            .unwrap(),
        Some(true)
    );
    store
        .observe_contracts("app", &[("new".into(), "new-digest".into())])
        .unwrap();
    assert_eq!(
        store
            .persistent_permission("allow-agent", "app", "old")
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .persistent_permission("deny-agent", "app", "old")
            .unwrap(),
        Some(false)
    );
    let count: usize = store
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM function_contracts", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 1);
}
