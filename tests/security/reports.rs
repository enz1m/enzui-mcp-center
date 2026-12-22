use super::*;

async fn app_v3(f: &Fixture, risk: FunctionRisk) -> UnixStream {
    let (mut stream, version) = enzui_mcp_center::app_client::connect_negotiated(
        &f.config.socket_path,
        &f.app,
        WireRole::App,
    )
    .await
    .unwrap();
    assert_eq!(
        version, 3,
        "commit reports require the negotiated version-3 connection"
    );
    let mut contract = registration();
    contract.functions[0].risk = risk;
    write_frame(
        &mut stream,
        &json!({"type":"register","registration":contract}),
    )
    .await
    .unwrap();
    assert!(
        matches!(
            read_frame::<_, BrokerToApp>(&mut stream).await.unwrap(),
            BrokerToApp::Registered
        ),
        "app registration must succeed before commit reporting"
    );
    stream
}

async fn raw_invocation(app: &mut UnixStream) -> Invocation {
    match timeout(Duration::from_secs(2), read_frame::<_, BrokerToApp>(app))
        .await
        .unwrap()
        .unwrap()
    {
        BrokerToApp::Invoke { invocation } => invocation,
        other => panic!("expected raw invocation: {other:?}"),
    }
}

async fn report_v3(
    app: &mut UnixStream,
    id: Uuid,
) -> enzui_mcp_center::commit_reports::CommitDisposition {
    write_frame(app, &json!({"type":"commit_report","invocation_id":id}))
        .await
        .unwrap();
    let ack: enzui_mcp_center::commit_reports::CommitAck =
        timeout(Duration::from_secs(2), read_frame(app))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(
        ack.invocation_id, id,
        "acknowledgment must identify the original invocation"
    );
    ack.disposition
}

async fn history_v3(f: &Fixture, credential: &CredentialFile, role: WireRole) -> serde_json::Value {
    let (mut stream, version) =
        enzui_mcp_center::app_client::connect_negotiated(&f.config.socket_path, credential, role)
            .await
            .unwrap();
    assert_eq!(
        version, 3,
        "commit reports require the negotiated version-3 connection"
    );
    let operation = json!({"operation":"list_commit_reports","cursor":null,"limit":20});
    let value = if role == WireRole::Agent {
        json!({"request_id":Uuid::new_v4(),"session_id":f.session,"operation":operation})
    } else {
        operation
    };
    write_frame(&mut stream, &value).await.unwrap();
    timeout(Duration::from_secs(2), read_frame(&mut stream))
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn v3_late_deadline_report_preserves_v2_result_dedupes_and_scopes_history() {
    use enzui_mcp_center::commit_reports::CommitDisposition as D;
    let f = Fixture::new().await;
    let mut app = app_v3(&f, FunctionRisk::Mutating).await;
    f.allow();
    let caller_id = Uuid::new_v4();
    let mut operation = invoke();
    if let AgentOperation::Invoke { timeout_ms, .. } = &mut operation {
        *timeout_ms = 40;
    }
    let mut caller = f.begin(&f.agent, f.session, caller_id, operation).await;
    let first = raw_invocation(&mut app).await;
    assert_ne!(first.invocation_id, caller_id);
    assert_eq!(
        response(&mut caller).await.unwrap_err().code,
        "deadline_exceeded"
    );
    assert!(
        matches!(read_frame::<_,BrokerToApp>(&mut app).await.unwrap(),BrokerToApp::Cancel {invocation_id,..} if invocation_id==first.invocation_id)
    );
    assert_eq!(report_v3(&mut app, first.invocation_id).await, D::Persisted);
    assert_eq!(
        report_v3(&mut app, first.invocation_id).await,
        D::AlreadyPersisted
    );
    let mine = history_v3(&f, &f.agent, WireRole::Agent).await;
    let rows = mine["result"]["Ok"]["reports"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0]["identity"]["invocation_id"],
        first.invocation_id.to_string()
    );
    assert_eq!(rows[0]["identity"]["request_id"], caller_id.to_string());
    assert_eq!(rows[0]["terminal_outcome"], "timeout");
    assert!(
        history_v3(&f, &f.other, WireRole::Agent).await["result"]["Ok"]["reports"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        history_v3(&f, &f.control, WireRole::Control).await["result"]["Ok"]["reports"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // The caller's reusable UUID cannot associate a new invocation with the old report.
    let mut next = f.begin(&f.agent, f.session, caller_id, invoke()).await;
    let second = raw_invocation(&mut app).await;
    assert_ne!(second.invocation_id, first.invocation_id);
    write_frame(&mut app,&json!({"type":"event","event":{"state":"completed","invocation_id":second.invocation_id,"result":{"value":"hello"}}})).await.unwrap();
    assert!(response(&mut next).await.is_ok());
    assert_eq!(
        report_v3(&mut app, second.invocation_id).await,
        D::Persisted
    );
    let audit = f
        .store
        .list_audit(None, 100, Some(&f.agent.id), None, None, None)
        .unwrap()
        .0;
    assert_eq!(
        audit
            .iter()
            .filter(|r| r.outcome == AuditOutcome::Timeout)
            .count(),
        1
    );
    assert_eq!(
        f.store
            .list_commit_reports(None, None, 100)
            .unwrap()
            .0
            .len(),
        2
    );
    drop(app);
    f.shutdown().await;
}

#[tokio::test]
async fn v3_report_real_storage_failure_is_retryable_and_new_connection_cannot_report_old_work() {
    use enzui_mcp_center::commit_reports::CommitDisposition as D;
    let f = Fixture::new().await;
    let mut app = app_v3(&f, FunctionRisk::Mutating).await;
    f.allow();
    let mut caller = f.begin(&f.agent, f.session, Uuid::new_v4(), invoke()).await;
    let job = raw_invocation(&mut app).await;
    let database = rusqlite::Connection::open(&f.config.database_path).unwrap();
    database.execute_batch("CREATE TRIGGER reject_report BEFORE INSERT ON commit_reports BEGIN SELECT RAISE(ABORT,'fixture unavailable'); END;").unwrap();
    assert_eq!(
        report_v3(&mut app, job.invocation_id).await,
        D::StorageUnavailable
    );
    assert!(
        f.store
            .list_commit_reports(None, None, 100)
            .unwrap()
            .0
            .is_empty()
    );
    database
        .execute_batch("DROP TRIGGER reject_report;")
        .unwrap();
    assert_eq!(report_v3(&mut app, job.invocation_id).await, D::Persisted);
    write_frame(&mut app,&json!({"type":"event","event":{"state":"completed","invocation_id":job.invocation_id,"result":{"value":"hello"}}})).await.unwrap();
    assert!(response(&mut caller).await.is_ok());
    assert_eq!(
        f.store.list_commit_reports(None, None, 100).unwrap().0[0].terminal_outcome,
        Some(AuditOutcome::Completed)
    );
    drop(app);
    timeout(Duration::from_secs(2),async {
        loop {
            if matches!(f.request(&f.agent,f.session,AgentOperation::ListApps {query:None,cursor:None,limit:20}).await.unwrap(),AgentPayload::Apps {apps,..} if apps.is_empty()) {break;}
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    let mut fresh = app_v3(&f, FunctionRisk::Mutating).await;
    assert_eq!(report_v3(&mut fresh, job.invocation_id).await, D::Refused);
    assert_eq!(
        report_v3(&mut fresh, Uuid::new_v4()).await,
        D::UnknownInvocation
    );
    drop(fresh);
    f.shutdown().await;
}

#[tokio::test]
async fn negotiated_client_refuses_tampered_v3_acceptance_without_downgrade() {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = directory.path().join("tampered.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let credential =
        enzui_mcp_center::crypto::make_credential(CredentialKind::Agent, "tamper-client", "Client");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        write_frame(
            &mut socket,
            &Challenge {
                version: 2,
                nonce: "33".repeat(32),
            },
        )
        .await
        .unwrap();
        let _: Authenticate = read_frame(&mut socket).await.unwrap();
        write_frame(&mut socket,&json!({"status":"accepted","display_name":"Client","proof":"00".repeat(32),"wire_version":3,"capabilities":["app_commit_reports_v1","agent_commit_report_history_v1"]})).await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "tampering must not reconnect with legacy auth"
        );
    });
    assert!(
        enzui_mcp_center::app_client::connect_negotiated(&path, &credential, WireRole::Agent)
            .await
            .is_err()
    );
    server.await.unwrap();
}

#[tokio::test]
async fn negotiated_client_never_downgrades_after_partial_acceptance() {
    use tokio::io::AsyncWriteExt;
    for partial in [vec![0], vec![0, 0, 0, 100, b'{']] {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = directory.path().join("truncated.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let credential = enzui_mcp_center::crypto::make_credential(
            CredentialKind::Agent,
            "truncation-client",
            "Client",
        );
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            write_frame(
                &mut socket,
                &Challenge {
                    version: 2,
                    nonce: "66".repeat(32),
                },
            )
            .await
            .unwrap();
            let auth: Authenticate = read_frame(&mut socket).await.unwrap();
            assert_eq!(auth.version, 3);
            socket.write_all(&partial).await.unwrap();
            socket.shutdown().await.unwrap();
            drop(socket);
            assert!(
                timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err(),
                "partial acceptance must not cause a legacy connection"
            );
        });
        assert!(
            enzui_mcp_center::app_client::connect_negotiated(&path, &credential, WireRole::Agent)
                .await
                .is_err()
        );
        server.await.unwrap();
    }
}
