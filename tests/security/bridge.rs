use super::*;

#[tokio::test]
async fn real_mcp_stdio_discovery_consent_invocation_and_cancellation() {
    let f = Fixture::new().await;
    let mut app = f.connect_app().await;
    let mut mcp = Mcp::start(&f).await;
    mcp.send(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
        .await;
    let catalog = mcp.response(2).await;
    let tools = catalog["result"]["tools"].as_array().unwrap();
    let mut names: Vec<_> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "enzui_apps",
            "enzui_call",
            "enzui_function",
            "enzui_functions"
        ]
    );
    assert!(tools.iter().all(|tool| tool["outputSchema"].is_object()));
    for tool in tools {
        if tool["name"] == "enzui_call" {
            assert_eq!(
                tool["inputSchema"]["properties"]["arguments"]["type"],
                "object"
            );
        } else {
            assert_eq!(tool["annotations"]["readOnlyHint"], true);
        }
    }
    assert!(!catalog.to_string().contains("Echo test"));
    assert_eq!(
        mcp.tool(3, "enzui_apps", json!({})).await["result"]["structuredContent"]["apps"][0]["id"],
        f.app.id
    );
    let functions = mcp
        .tool(4, "enzui_functions", json!({"app_id":f.app.id}))
        .await;
    assert!(!functions.to_string().contains("input_schema"));
    assert_eq!(
        mcp.tool(
            5,
            "enzui_function",
            json!({"app_id":f.app.id,"function_id":"echo"})
        )
        .await["result"]["structuredContent"]["function"]["input_schema"]["type"],
        "object"
    );
    let args = json!({"app_id":f.app.id,"function_id":"echo","arguments":{"value":"hello"}});
    let denied = mcp.tool(6, "enzui_call", args.clone()).await;
    assert_eq!(denied["result"]["isError"], true);
    let error: BrokerError =
        serde_json::from_str(denied["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(error.code, "permission_required");
    let request_id = error.details["request_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let pending = f.control(ControlRequest::ListPending).await.unwrap();
    assert!(
        matches!(pending, ControlPayload::Pending { requests } if requests[0].agent_id == f.agent.id && requests[0].agent_name == "Agent A")
    );
    f.control(ControlRequest::Decide {
        request_id,
        decision: ConsentDecision::Session,
    })
    .await
    .unwrap();
    mcp.send(json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"enzui_call","arguments":args}})).await;
    let call = invocation(&mut app).await;
    assert_eq!(call.caller.display_name, "Agent A");
    app.send_event(InvocationEvent::Completed {
        invocation_id: call.invocation_id,
        result: json!({"value":"from app"}),
    })
    .await
    .unwrap();
    assert_eq!(
        mcp.response(7).await["result"]["structuredContent"]["result"]["value"],
        "from app"
    );
    mcp.send(json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"enzui_call","arguments":args}})).await;
    let call = invocation(&mut app).await;
    mcp.send(json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":8,"reason":"test cancel"}})).await;
    assert!(
        matches!(timeout(Duration::from_secs(2), app.next()).await.unwrap().unwrap(), BrokerToApp::Cancel { invocation_id, .. } if invocation_id == call.invocation_id)
    );
    assert_eq!(
        mcp.tool(9, "enzui_apps", json!({"limit":0})).await["result"]["isError"],
        true
    );
    mcp.child.kill().await.unwrap();
    f.shutdown().await;
}

#[tokio::test]
async fn normal_mcp_exit_releases_its_session_permissions() {
    for signal in [None, Some("-TERM"), Some("-INT")] {
        let f = Fixture::new().await;
        let mut app = f.connect_app().await;
        let mut mcp = Mcp::start(&f).await;
        let args = json!({"app_id":f.app.id,"function_id":"echo","arguments":{"value":"hello"}});
        assert_eq!(
            mcp.tool(2, "enzui_call", args).await["result"]["isError"],
            true
        );
        let ControlPayload::Pending { requests } =
            f.control(ControlRequest::ListPending).await.unwrap()
        else {
            panic!("expected pending request");
        };
        let session = requests[0].session_id;
        f.control(ControlRequest::Decide {
            request_id: requests[0].request_id,
            decision: ConsentDecision::Session,
        })
        .await
        .unwrap();
        let mut call = f.begin(&f.agent, session, Uuid::new_v4(), invoke()).await;
        let id = invocation(&mut app).await.invocation_id;
        app.send_event(InvocationEvent::Completed {
            invocation_id: id,
            result: json!({"value":"ok"}),
        })
        .await
        .unwrap();
        response(&mut call).await.unwrap();
        let Mcp {
            mut child,
            input,
            output: _,
        } = mcp;
        let _open_stdin = if let Some(signal) = signal {
            assert!(
                std::process::Command::new("kill")
                    .args([signal, &child.id().unwrap().to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
            Some(input)
        } else {
            drop(input);
            None
        };
        assert!(
            timeout(Duration::from_secs(3), child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
        assert_eq!(
            f.request(&f.agent, session, invoke())
                .await
                .unwrap_err()
                .code,
            "permission_required"
        );
        f.shutdown().await;
    }
}

#[tokio::test]
async fn mcp_eof_cancels_live_work_before_sdk_response_drain() {
    let f = Fixture::new().await;
    let mut app = f.connect_app().await;
    let mut mcp = Mcp::start(&f).await;
    let args = json!({"app_id":f.app.id,"function_id":"echo","arguments":{"value":"hello"},"timeout_ms":60_000});
    assert_eq!(
        mcp.tool(2, "enzui_call", args.clone()).await["result"]["isError"],
        true
    );
    let ControlPayload::Pending { requests } =
        f.control(ControlRequest::ListPending).await.unwrap()
    else {
        panic!("expected pending request");
    };
    let session = requests[0].session_id;
    f.control(ControlRequest::Decide {
        request_id: requests[0].request_id,
        decision: ConsentDecision::Session,
    })
    .await
    .unwrap();
    mcp.send(json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"enzui_call","arguments":args}})).await;
    // Keep the invocation pending so EOF is the only way it can finish.
    let id = invocation(&mut app).await.invocation_id;
    app.send_event(InvocationEvent::Accepted { invocation_id: id })
        .await
        .unwrap();
    let Mcp {
        mut child,
        input,
        output: _output,
    } = mcp;
    drop(input);
    assert!(
        matches!(timeout(Duration::from_secs(2), app.next()).await.expect("EOF did not cancel before SDK response drain").unwrap(),
            BrokerToApp::Cancel { invocation_id, .. } if invocation_id == id)
    );
    assert!(
        timeout(Duration::from_secs(2), child.wait())
            .await
            .expect("adapter stayed alive after EOF cancellation")
            .unwrap()
            .success()
    );
    assert_eq!(
        f.request(&f.agent, session, invoke())
            .await
            .unwrap_err()
            .code,
        "permission_required"
    );
    f.shutdown().await;
}

#[tokio::test]
async fn authentication_rejects_wrong_role_proof_replay_version_and_unknown_fields() {
    use enzui_mcp_center::crypto::{ProofContext, random_hex};
    let f = Fixture::new().await;
    let mut captured = None;
    for case in ["capture", "role", "proof", "replay", "version", "unknown"] {
        let mut stream = UnixStream::connect(&f.config.socket_path).await.unwrap();
        let challenge: Challenge = read_frame(&mut stream).await.unwrap();
        let nonce = random_hex(32);
        let context = ProofContext {
            server_nonce: &challenge.nonce,
            client_nonce: &nonce,
            role: WireRole::Agent,
            credential_id: &f.agent.id,
            uid: nix::unistd::Uid::effective().as_raw(),
        };
        let mut authenticate = json!({"version":PROTOCOL_VERSION,"role":"agent","credential_id":f.agent.id,"client_nonce":nonce,"proof":context.proof(&f.agent.secret_bytes().unwrap(), "client")});
        match case {
            "capture" => captured = Some(authenticate.clone()),
            "role" => authenticate["role"] = json!("control"),
            "proof" => authenticate["proof"] = json!("00".repeat(32)),
            "replay" => authenticate = captured.clone().unwrap(),
            "version" => authenticate["version"] = json!(1),
            "unknown" => authenticate["S3CR3T"] = json!("do not log"),
            _ => unreachable!(),
        }
        write_frame(&mut stream, &authenticate).await.unwrap();
        let response = timeout(
            Duration::from_secs(2),
            read_frame::<_, AuthenticationResult>(&mut stream),
        )
        .await
        .unwrap();
        if case == "capture" {
            assert!(matches!(
                response.unwrap(),
                AuthenticationResult::Accepted { .. }
            ));
        } else {
            assert!(response.is_err(), "accepted attack {case}");
        }
    }
    f.shutdown().await;
}

#[tokio::test]
async fn client_rejects_impostor_broker_and_insecure_socket_before_registration() {
    use enzui_mcp_center::crypto::random_hex;
    for reflected in [false, true] {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let socket = dir.path().join("fake.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let fake = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            write_frame(
                &mut stream,
                &Challenge {
                    version: PROTOCOL_VERSION,
                    nonce: random_hex(32),
                },
            )
            .await
            .unwrap();
            let authenticate: Authenticate = read_frame(&mut stream).await.unwrap();
            let mut reply = json!({"status":"accepted","display_name":"Impostor"});
            if reflected {
                reply["proof"] = json!(authenticate.proof);
            }
            write_frame(&mut stream, &reply).await.unwrap();
            assert!(
                read_frame::<_, AppToBroker>(&mut stream).await.is_err(),
                "impostor obtained registration"
            );
        });
        let credential = make_credential(CredentialKind::App, "dev.enzim.Test", "Test");
        assert!(
            connect_authenticated(&socket, &credential, WireRole::App)
                .await
                .is_err()
        );
        fake.await.unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            connect_authenticated(&socket, &credential, WireRole::App)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn registration_rejects_identity_duplicate_schema_and_metadata_errors() {
    let f = Fixture::new().await;
    for case in [
        "identity",
        "duplicate",
        "schema",
        "capability",
        "schema_secret",
        "external_ref",
    ] {
        let mut registration = registration();
        match case {
            "identity" => registration.app.id = "other.app".into(),
            "duplicate" => registration
                .functions
                .push(registration.functions[0].clone()),
            "schema" => registration.functions[0].input_schema = json!({"type":"array"}),
            "capability" => {
                registration.functions[0].required_capabilities = vec!["invalid/capability".into()];
            }
            "schema_secret" => {
                registration.functions[0].input_schema =
                    json!({"type":"object","properties":{"S3CR3T":{"type":"not-a-type"}}});
            }
            "external_ref" => {
                registration.functions[0].input_schema =
                    json!({"type":"object","$ref":"file:///etc/passwd"});
            }
            _ => unreachable!(),
        }
        let error = AppClient::connect(
            &AppClientConfig {
                socket_path: f.config.socket_path.clone(),
                credential_path: f.app_path.clone(),
            },
            registration,
        )
        .await
        .err()
        .expect("invalid registration accepted");
        assert!(!format!("{error:#}").contains("S3CR3T"));
    }
    let _app = f.connect_app().await;
    assert!(
        AppClient::connect(
            &AppClientConfig {
                socket_path: f.config.socket_path.clone(),
                credential_path: f.app_path.clone()
            },
            registration()
        )
        .await
        .is_err()
    );
    f.shutdown().await;
}

#[tokio::test]
async fn rotated_credential_does_not_reauthorize_an_old_authenticated_connection() {
    let f = Fixture::new().await;
    let mut stale = connect_authenticated(&f.config.socket_path, &f.agent, WireRole::Agent)
        .await
        .unwrap();
    f.control(ControlRequest::RevokeCredential {
        credential_id: f.agent.id.clone(),
    })
    .await
    .unwrap();
    let replacement = make_credential(CredentialKind::Agent, &f.agent.id, "Replacement");
    f.store.enroll(&replacement).unwrap();
    write_frame(
        &mut stale,
        &AgentRequest {
            request_id: Uuid::new_v4(),
            session_id: f.session,
            operation: AgentOperation::ListApps {
                query: None,
                cursor: None,
                limit: 20,
            },
        },
    )
    .await
    .unwrap();
    assert_eq!(
        response(&mut stale).await.unwrap_err().code,
        "credential_revoked"
    );
    f.request(
        &replacement,
        f.session,
        AgentOperation::ListApps {
            query: None,
            cursor: None,
            limit: 20,
        },
    )
    .await
    .unwrap();
    assert!(
        connect_authenticated(&f.config.socket_path, &f.agent, WireRole::Agent)
            .await
            .is_err()
    );
    f.shutdown().await;
}

#[tokio::test]
async fn consent_uses_enrolled_app_identity_not_a_claimed_registration_name() {
    let f = Fixture::new().await;
    let mut registration = registration();
    registration.app.name = "Spoofed System Settings".into();
    let _app = AppClient::connect(
        &AppClientConfig {
            socket_path: f.config.socket_path.clone(),
            credential_path: f.app_path.clone(),
        },
        registration,
    )
    .await
    .unwrap();
    f.pending().await;
    let ControlPayload::Pending { requests } =
        f.control(ControlRequest::ListPending).await.unwrap()
    else {
        panic!("expected consent request");
    };
    assert_eq!(requests[0].app_name, f.app.display_name);
    assert_eq!(requests[0].app_id, f.app.id);
    f.shutdown().await;
}
