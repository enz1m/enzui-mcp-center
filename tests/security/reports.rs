use super::*;

// Raw v3 frames test report admission independently of the legacy AppClient.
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
    // A fresh same-credential connection is a new authority generation.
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
async fn v2_rejects_extension_frames_and_v3_history_rejects_agent_identity_spoofing() {
    let f = Fixture::new().await;
    let mut legacy = connect_authenticated(&f.config.socket_path, &f.agent, WireRole::Agent)
        .await
        .unwrap();
    write_frame(&mut legacy,&json!({"request_id":Uuid::new_v4(),"session_id":f.session,"operation":{"operation":"list_commit_reports","cursor":null,"limit":20}})).await.unwrap();
    assert!(
        timeout(
            Duration::from_secs(2),
            read_frame::<_, serde_json::Value>(&mut legacy)
        )
        .await
        .unwrap()
        .is_err()
    );
    let (mut v3, _) = enzui_mcp_center::app_client::connect_negotiated(
        &f.config.socket_path,
        &f.agent,
        WireRole::Agent,
    )
    .await
    .unwrap();
    write_frame(&mut v3,&json!({"request_id":Uuid::new_v4(),"session_id":f.session,"operation":{"operation":"list_commit_reports","cursor":null,"limit":20,"agent_id":f.other.id}})).await.unwrap();
    assert!(
        timeout(
            Duration::from_secs(2),
            read_frame::<_, serde_json::Value>(&mut v3)
        )
        .await
        .unwrap()
        .is_err()
    );
    f.store.revoke_credential(&f.agent.id).unwrap();
    assert!(
        enzui_mcp_center::app_client::connect_negotiated(
            &f.config.socket_path,
            &f.agent,
            WireRole::Agent
        )
        .await
        .is_err()
    );
    f.shutdown().await;
}

#[tokio::test]
async fn v3_read_only_invocations_cannot_generate_commit_history() {
    use enzui_mcp_center::commit_reports::CommitDisposition as D;
    let f = Fixture::new().await;
    let mut app = app_v3(&f, FunctionRisk::ReadOnly).await;
    f.allow();
    let mut caller = f.begin(&f.agent, f.session, Uuid::new_v4(), invoke()).await;
    let job = raw_invocation(&mut app).await;
    assert_eq!(
        report_v3(&mut app, job.invocation_id).await,
        D::UnknownInvocation
    );
    write_frame(&mut app,&json!({"type":"event","event":{"state":"completed","invocation_id":job.invocation_id,"result":{"value":"hello"}}})).await.unwrap();
    assert!(response(&mut caller).await.is_ok());
    assert!(
        f.store
            .list_commit_reports(None, None, 100)
            .unwrap()
            .0
            .is_empty()
    );
    drop(app);
    f.shutdown().await;
}

#[tokio::test]
async fn negotiated_client_legacy_reconnects_once_before_any_operation() {
    use enzui_mcp_center::crypto::ProofContext;
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = directory.path().join("legacy.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let credential = enzui_mcp_center::crypto::make_credential(
        CredentialKind::Agent,
        "legacy-client",
        "Legacy client",
    );
    let secret = credential.secret_bytes().unwrap();
    let peer = credential.clone();
    let server = tokio::spawn(async move {
        for expected in [3, 2] {
            let (mut socket, _) = listener.accept().await.unwrap();
            let nonce = "22".repeat(32);
            write_frame(
                &mut socket,
                &Challenge {
                    version: 2,
                    nonce: nonce.clone(),
                },
            )
            .await
            .unwrap();
            let auth: Authenticate = read_frame(&mut socket).await.unwrap();
            assert_eq!(auth.version, expected);
            assert_eq!(auth.credential_id, peer.id);
            let proof = ProofContext {
                server_nonce: &nonce,
                client_nonce: &auth.client_nonce,
                role: auth.role,
                credential_id: &peer.id,
                uid: nix::unistd::Uid::effective().as_raw(),
            };
            if expected == 3 {
                assert!(proof.verify_v3(
                    &secret,
                    "client",
                    &enzui_mcp_center::commit_reports::COMMIT_CAPABILITIES,
                    &auth.proof
                ));
                // A legacy broker rejects unsupported auth before registration.
                drop(socket);
            } else {
                assert!(proof.verify(&secret, "client", &auth.proof));
                write_frame(
                    &mut socket,
                    &AuthenticationResult::Accepted {
                        display_name: peer.display_name.clone(),
                        proof: proof.proof(&secret, "broker"),
                    },
                )
                .await
                .unwrap();
            }
        }
    });
    let (_stream, version) =
        enzui_mcp_center::app_client::connect_negotiated(&path, &credential, WireRole::Agent)
            .await
            .unwrap();
    assert_eq!(version, 2);
    server.await.unwrap();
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
async fn v3_report_after_caller_disconnect_keeps_cancelled_outcome() {
    use enzui_mcp_center::commit_reports::CommitDisposition as D;
    let f = Fixture::new().await;
    let mut app = app_v3(&f, FunctionRisk::Mutating).await;
    f.allow();
    let caller = f.begin(&f.agent, f.session, Uuid::new_v4(), invoke()).await;
    let job = raw_invocation(&mut app).await;
    drop(caller);
    let cancel: BrokerToApp = timeout(Duration::from_secs(2), read_frame(&mut app))
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(cancel, BrokerToApp::Cancel { invocation_id, .. } if invocation_id == job.invocation_id)
    );
    assert_eq!(report_v3(&mut app, job.invocation_id).await, D::Persisted);
    let records = history_v3(&f, &f.agent, WireRole::Agent).await;
    assert_eq!(
        records["result"]["Ok"]["reports"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        records["result"]["Ok"]["reports"][0]["terminal_outcome"],
        "cancelled"
    );
    drop(app);
    f.shutdown().await;
}

#[tokio::test]
async fn negotiated_legacy_retry_shares_original_five_second_budget() {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = directory.path().join("slow-legacy.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let credential =
        enzui_mcp_center::crypto::make_credential(CredentialKind::Agent, "slow-client", "Client");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        write_frame(
            &mut socket,
            &Challenge {
                version: 2,
                nonce: "44".repeat(32),
            },
        )
        .await
        .unwrap();
        let auth: Authenticate = read_frame(&mut socket).await.unwrap();
        assert_eq!(auth.version, 3);
        tokio::time::sleep(Duration::from_secs(4)).await;
        drop(socket);
        let (mut retry, _) = listener.accept().await.unwrap();
        write_frame(
            &mut retry,
            &Challenge {
                version: 2,
                nonce: "55".repeat(32),
            },
        )
        .await
        .unwrap();
        let auth: Authenticate = read_frame(&mut retry).await.unwrap();
        assert_eq!(auth.version, 2);
        tokio::time::sleep(Duration::from_secs(3)).await;
    });
    let started = std::time::Instant::now();
    let result =
        enzui_mcp_center::app_client::connect_negotiated(&path, &credential, WireRole::Agent).await;
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("negotiation timed out")
    );
    assert!(started.elapsed() >= Duration::from_secs(5));
    assert!(started.elapsed() < Duration::from_secs(6));
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn v3_unknown_report_burst_is_bounded_and_never_writes_history() {
    use enzui_mcp_center::commit_reports::CommitAck;
    let f = Fixture::new().await;
    let mut app = app_v3(&f, FunctionRisk::Mutating).await;
    let unknown = Uuid::new_v4();
    for _ in 0..200 {
        if write_frame(
            &mut app,
            &json!({"type":"commit_report","invocation_id":unknown}),
        )
        .await
        .is_err()
        {
            break;
        }
    }
    let frames = timeout(Duration::from_secs(2), async {
        let mut count = 0;
        while let Ok(ack) = read_frame::<_, CommitAck>(&mut app).await {
            assert_eq!(ack.invocation_id, unknown);
            assert_eq!(
                ack.disposition,
                enzui_mcp_center::commit_reports::CommitDisposition::UnknownInvocation
            );
            count += 1;
        }
        count
    })
    .await
    .expect("flooded connection must close");
    assert!(frames < 200, "every unknown frame must cost a token");
    assert!(
        f.store
            .list_commit_reports(None, None, 100)
            .unwrap()
            .0
            .is_empty()
    );
    drop(app);
    f.shutdown().await;
}

#[tokio::test]
async fn real_stdio_adapter_queries_history_without_adding_tools() {
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let f = Fixture::new().await;
    let mut app = app_v3(&f, FunctionRisk::Mutating).await;
    f.allow();
    let mut caller = f.begin(&f.agent, f.session, Uuid::new_v4(), invoke()).await;
    let job = raw_invocation(&mut app).await;
    assert_eq!(
        report_v3(&mut app, job.invocation_id).await,
        enzui_mcp_center::commit_reports::CommitDisposition::Persisted
    );
    write_frame(&mut app, &json!({"type":"event","event":{"state":"completed","invocation_id":job.invocation_id,"result":{"value":"hello"}}})).await.unwrap();
    assert!(response(&mut caller).await.is_ok());
    let credential = f._dir.path().join("adapter-agent.json");
    write_credential(&credential, &f.agent).unwrap();
    let mut process = tokio::process::Command::new(env!("CARGO_BIN_EXE_enzui-mcp"))
        .arg("--credential")
        .arg(&credential)
        .arg("--socket")
        .arg(&f.config.socket_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = process.stdin.take().unwrap();
    let mut output = BufReader::new(process.stdout.take().unwrap()).lines();
    async fn send(input: &mut tokio::process::ChildStdin, value: serde_json::Value) {
        let mut bytes = serde_json::to_vec(&value).unwrap();
        bytes.push(b'\n');
        input.write_all(&bytes).await.unwrap();
        input.flush().await.unwrap();
    }
    async fn reply(
        output: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
        id: u64,
    ) -> serde_json::Value {
        timeout(Duration::from_secs(5), async {
            loop {
                let line = output.next_line().await.unwrap().expect("adapter response");
                let value: serde_json::Value = serde_json::from_str(&line).unwrap();
                if value["id"] == id {
                    return value;
                }
            }
        })
        .await
        .unwrap()
    }
    send(&mut input,json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"untrusted-other-agent","version":"1"}}})).await;
    assert!(reply(&mut output, 1).await.get("result").is_some());
    send(
        &mut input,
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;
    send(
        &mut input,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(
        reply(&mut output, 2).await["result"]["tools"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    send(&mut input,json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"enzui_apps","arguments":{"commit_reports":{"limit":20}}}})).await;
    let history = reply(&mut output, 3).await;
    let content = &history["result"]["structuredContent"];
    assert_eq!(content["type"], "commit_reports");
    assert_eq!(content["reports"].as_array().unwrap().len(), 1);
    assert_eq!(content["reports"][0]["identity"]["agent_id"], f.agent.id);
    assert_eq!(content["reports"][0]["terminal_outcome"], "completed");
    send(&mut input,json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"enzui_apps","arguments":{}}})).await;
    let normal = reply(&mut output, 4).await;
    assert!(normal["result"]["structuredContent"].get("apps").is_some());
    send(&mut input,json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"enzui_apps","arguments":{"commit_reports":{},"limit":20}}})).await;
    let mixed = reply(&mut output, 5).await;
    assert!(mixed.get("error").is_some() || mixed["result"]["isError"] == true);
    drop(input);
    assert!(
        timeout(Duration::from_secs(5), process.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    drop(app);
    f.shutdown().await;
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
