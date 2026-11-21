use super::*;

#[tokio::test]
async fn missing_broker_is_a_structured_tool_error_not_a_protocol_failure() {
    let f = Fixture::new().await;
    let mut mcp = Mcp::start(&f).await;
    f.shutdown().await;
    let result = mcp.tool(2, "enzui_apps", json!({})).await;
    assert_eq!(result["result"]["isError"], true);
    let error: BrokerError =
        serde_json::from_str(result["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(error.code, "broker_unavailable");
    mcp.child.kill().await.unwrap();
}

#[tokio::test]
async fn permission_revocation_cancels_an_inflight_call() {
    let f = Fixture::new().await;
    let mut app = f.connect_app().await;
    f.allow();
    let mut call = f.begin(&f.agent, f.session, Uuid::new_v4(), invoke()).await;
    let invocation = invocation(&mut app).await;
    f.control(ControlRequest::RevokePermission {
        agent_id: f.agent.id.clone(),
        app_id: f.app.id.clone(),
        function_id: "echo".into(),
    })
    .await
    .unwrap();
    assert_eq!(response(&mut call).await.unwrap_err().code, "cancelled");
    assert!(
        matches!(app.next().await.unwrap(), BrokerToApp::Cancel { invocation_id, .. } if invocation_id == invocation.invocation_id)
    );
    f.pending().await;
    f.shutdown().await;
}

#[tokio::test]
async fn interrupted_calls_leave_metadata_audit_but_never_argument_data() {
    let f = Fixture::new().await;
    let mut app = f.connect_app().await;
    f.allow();
    let mut operation = invoke();
    if let AgentOperation::Invoke { arguments, .. } = &mut operation {
        *arguments = json!({"value":"S3CR3T-audit-payload"});
    }
    let call = f
        .begin(&f.agent, f.session, Uuid::new_v4(), operation)
        .await;
    let accepted = invocation(&mut app).await;
    assert_eq!(accepted.arguments["value"], "S3CR3T-audit-payload");
    drop(call);
    assert!(matches!(
        timeout(Duration::from_secs(1), app.next())
            .await
            .unwrap()
            .unwrap(),
        BrokerToApp::Cancel { .. }
    ));
    let database = rusqlite::Connection::open(&f.config.database_path).unwrap();
    let rows: Vec<(String, String, String, String)> = database
        .prepare("SELECT agent_id,app_id,function_id,outcome FROM audit")
        .unwrap()
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(rows.iter().any(|row| row.3 == "dispatched"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("S3CR3T"));
    f.shutdown().await;
}

#[tokio::test]
async fn restart_preserves_persistent_policy_but_not_ephemeral_grants() {
    for decision in [
        ConsentDecision::Always,
        ConsentDecision::Session,
        ConsentDecision::Once,
    ] {
        let mut f = Fixture::new().await;
        let app = f.connect_app().await;
        let pending = f.pending().await;
        f.control(ControlRequest::Decide {
            request_id: pending,
            decision,
        })
        .await
        .unwrap();
        let denied = f.request(&f.other, f.session, invoke()).await.unwrap_err();
        let request_id = denied.details["request_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        f.control(ControlRequest::Decide {
            request_id,
            decision: ConsentDecision::Never,
        })
        .await
        .unwrap();
        f.restart().await;
        drop(app);
        let mut app = f.connect_app().await;
        assert_eq!(
            f.request(&f.other, f.session, invoke())
                .await
                .unwrap_err()
                .code,
            "permission_denied"
        );
        if decision == ConsentDecision::Always {
            let mut call = f.begin(&f.agent, f.session, Uuid::new_v4(), invoke()).await;
            let id = invocation(&mut app).await.invocation_id;
            app.send_event(InvocationEvent::Completed {
                invocation_id: id,
                result: json!({"value":"persisted"}),
            })
            .await
            .unwrap();
            assert!(response(&mut call).await.is_ok());
        } else {
            f.pending().await;
        }
        f.shutdown().await;
    }
}

#[tokio::test]
async fn malformed_and_denied_requests_do_not_bypass_the_broker_rate_limit() {
    let f = Fixture::new().await;
    let _app = f.connect_app().await;
    let mut malformed = invoke();
    if let AgentOperation::Invoke { arguments, .. } = &mut malformed {
        *arguments = json!(null);
    }
    assert_eq!(
        f.request(&f.agent, f.session, malformed)
            .await
            .unwrap_err()
            .code,
        "schema_validation_failed"
    );
    for _ in 0..199 {
        assert_eq!(
            f.request(&f.agent, f.session, invoke())
                .await
                .unwrap_err()
                .code,
            "permission_required"
        );
    }
    assert_eq!(
        f.request(&f.agent, f.session, invoke())
            .await
            .unwrap_err()
            .code,
        "rate_limited"
    );
    assert_eq!(
        f.request(&f.other, f.session, invoke())
            .await
            .unwrap_err()
            .code,
        "permission_required"
    );
    let pending = f.control(ControlRequest::ListPending).await.unwrap();
    assert!(matches!(pending, ControlPayload::Pending { requests } if requests.len() == 2));
    f.shutdown().await;
}

#[tokio::test]
async fn external_effect_without_review_contract_is_rejected_even_with_persistent_allow() {
    let f = Fixture::new().await;
    let mut catalog = registration();
    catalog.functions[0].risk = FunctionRisk::ExternalSideEffect;
    let mut app = AppClient::connect(
        &AppClientConfig {
            socket_path: f.config.socket_path.clone(),
            credential_path: f.app_path.clone(),
        },
        catalog,
    )
    .await
    .unwrap();
    f.allow();
    assert_eq!(
        f.request(&f.agent, f.session, invoke())
            .await
            .unwrap_err()
            .code,
        "user_review_required"
    );
    assert!(
        timeout(Duration::from_millis(50), app.next())
            .await
            .is_err()
    );
    f.shutdown().await;
}

#[tokio::test]
async fn review_contract_dispatches_only_after_normal_broker_authorization() {
    let f = Fixture::new().await;
    let mut catalog = registration();
    catalog.functions[0].risk = FunctionRisk::ExternalSideEffect;
    catalog.functions[0]
        .required_capabilities
        .push("ui.user_review".into());
    let mut app = AppClient::connect(
        &AppClientConfig {
            socket_path: f.config.socket_path.clone(),
            credential_path: f.app_path.clone(),
        },
        catalog,
    )
    .await
    .unwrap();
    assert_eq!(
        f.request(&f.agent, f.session, invoke())
            .await
            .unwrap_err()
            .code,
        "permission_required"
    );
    f.allow();
    let mut stream = f.begin(&f.agent, f.session, Uuid::new_v4(), invoke()).await;
    let call = invocation(&mut app).await;
    app.send_event(InvocationEvent::Completed {
        invocation_id: call.invocation_id,
        result: json!({"value":"awaiting_user"}),
    })
    .await
    .unwrap();
    assert!(
        matches!(response(&mut stream).await.unwrap(),AgentPayload::Invocation {result,..} if result["value"]=="awaiting_user")
    );
    f.shutdown().await;
}

#[tokio::test]
async fn only_control_identity_can_change_the_persistent_review_policy() {
    let f = Fixture::new().await;
    assert!(matches!(
        f.control(ControlRequest::GetInteractionPolicy)
            .await
            .unwrap(),
        ControlPayload::InteractionPolicy {
            require_user_review: true
        }
    ));
    let mut spoof = f.agent.clone();
    spoof.kind = CredentialKind::Control;
    assert!(
        connect_authenticated(&f.config.socket_path, &spoof, WireRole::Control)
            .await
            .is_err()
    );
    f.control(ControlRequest::SetInteractionPolicy {
        require_user_review: false,
    })
    .await
    .unwrap();
    assert!(!f.store.interaction_policy().unwrap());
    f.control(ControlRequest::SetInteractionPolicy {
        require_user_review: true,
    })
    .await
    .unwrap();
    assert!(f.store.interaction_policy().unwrap());
    f.shutdown().await;
}
