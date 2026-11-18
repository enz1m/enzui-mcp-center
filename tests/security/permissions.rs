use super::*;

#[tokio::test]
async fn cancellation_is_owned_by_agent_and_session() {
    let f = Fixture::new().await;
    let mut app = f.connect_app().await;
    f.allow();
    let id = Uuid::new_v4();
    let mut call = f.begin(&f.agent, f.session, id, invoke()).await;
    let app_id = invocation(&mut app).await.invocation_id;
    assert_ne!(app_id, id, "app invocation IDs are broker-generated");
    for (credential, session) in [(&f.other, f.session), (&f.agent, Uuid::new_v4())] {
        let error = f
            .request(
                credential,
                session,
                AgentOperation::CancelInvocation { invocation_id: id },
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, "invocation_not_found");
    }
    f.request(
        &f.agent,
        f.session,
        AgentOperation::CancelInvocation { invocation_id: id },
    )
    .await
    .unwrap();
    assert!(
        matches!(app.next().await.unwrap(), BrokerToApp::Cancel { invocation_id, .. } if invocation_id == app_id)
    );
    assert_eq!(response(&mut call).await.unwrap_err().code, "cancelled");
    f.shutdown().await;
}

#[tokio::test]
async fn rotated_app_credential_does_not_reauthorize_an_old_registered_connection() {
    let f = Fixture::new().await;
    let _app = f.connect_app().await;
    // Exercise the same persisted rotation as revoke + CLI reenrollment while
    // retaining an old app connection, independently of disconnect notification.
    f.store.revoke_credential(&f.app.id).unwrap();
    let replacement = make_credential(CredentialKind::App, &f.app.id, "Replacement");
    f.store.enroll(&replacement).unwrap();
    f.allow();
    let error = f.request(&f.agent, f.session, invoke()).await.unwrap_err();
    assert_eq!(error.code, "app_unavailable");
    f.shutdown().await;
}

#[tokio::test]
async fn duplicate_request_id_cannot_replace_live_call() {
    let f = Fixture::new().await;
    let mut app = f.connect_app().await;
    f.allow();
    let id = Uuid::new_v4();
    let mut first = f.begin(&f.agent, f.session, id, invoke()).await;
    let app_id = invocation(&mut app).await.invocation_id;
    let mut duplicate = f.begin(&f.agent, f.session, id, invoke()).await;
    assert_eq!(
        response(&mut duplicate).await.unwrap_err().code,
        "duplicate_request"
    );
    app.send_event(InvocationEvent::Completed {
        invocation_id: app_id,
        result: json!({"value":"ok"}),
    })
    .await
    .unwrap();
    assert!(response(&mut first).await.is_ok());
    f.shutdown().await;
}

#[tokio::test]
async fn once_is_session_scoped_and_consumed_only_once() {
    let f = Fixture::new().await;
    let mut app = f.connect_app().await;
    let id = f.pending().await;
    f.control(ControlRequest::Decide {
        request_id: id,
        decision: ConsentDecision::Once,
    })
    .await
    .unwrap();
    let error = f
        .request(&f.agent, Uuid::new_v4(), invoke())
        .await
        .unwrap_err();
    assert_eq!(error.code, "permission_required");
    let mut call = f.begin(&f.agent, f.session, Uuid::new_v4(), invoke()).await;
    let invocation = invocation(&mut app).await;
    app.send_event(InvocationEvent::Completed {
        invocation_id: invocation.invocation_id,
        result: json!({"value":"ok"}),
    })
    .await
    .unwrap();
    assert!(response(&mut call).await.is_ok());
    assert_eq!(
        f.request(&f.agent, f.session, invoke())
            .await
            .unwrap_err()
            .code,
        "permission_required"
    );
    f.shutdown().await;
}

#[tokio::test]
async fn control_history_is_bounded_metadata_only_and_frontend_ready() {
    let f = Fixture::new().await;
    let mut app = f.connect_app().await;
    f.allow();
    let request_id = Uuid::new_v4();
    let mut call = f.begin(&f.agent, f.session, request_id, invoke()).await;
    let invocation = invocation(&mut app).await;
    app.send_event(InvocationEvent::Completed {
        invocation_id: invocation.invocation_id,
        result: json!({"value":"S3CR3T_RESPONSE"}),
    })
    .await
    .unwrap();
    assert!(response(&mut call).await.is_ok());

    let credentials = f.control(ControlRequest::ListCredentials).await.unwrap();
    let encoded = serde_json::to_string(&credentials).unwrap();
    assert!(encoded.contains("Agent A"));
    assert!(!encoded.contains(&f.agent.secret));

    let ControlPayload::Permissions { permissions } =
        f.control(ControlRequest::ListPermissions).await.unwrap()
    else {
        panic!("expected permissions");
    };
    let permission = permissions
        .iter()
        .find(|record| record.agent_id == f.agent.id && record.app_id == f.app.id)
        .unwrap();
    assert_eq!(permission.agent_name.as_deref(), Some("Agent A"));
    assert_eq!(permission.app_name.as_deref(), Some("Test"));
    assert!(permission.updated_unix_ms > 0);

    let ControlPayload::Audit {
        records,
        next_cursor,
    } = f
        .control(ControlRequest::ListAudit {
            cursor: None,
            limit: 1,
            agent_id: Some(f.agent.id.clone()),
            app_id: Some(f.app.id.clone()),
            function_id: Some("echo".into()),
            outcome: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected audit page");
    };
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].request_id, Some(request_id));
    assert_eq!(records[0].outcome, AuditOutcome::Completed);
    assert_eq!(records[0].agent_name.as_deref(), Some("Agent A"));
    assert!(next_cursor.is_some());
    let encoded = serde_json::to_string(&records).unwrap();
    assert!(!encoded.contains("hello"));
    assert!(!encoded.contains("S3CR3T_RESPONSE"));
    assert!(!encoded.contains("result"));
    assert_eq!(
        f.control(ControlRequest::ListAudit {
            cursor: None,
            limit: 0,
            agent_id: None,
            app_id: None,
            function_id: None,
            outcome: None,
        })
        .await
        .unwrap_err()
        .code,
        "invalid_input"
    );
    assert_eq!(
        f.control(ControlRequest::ClearAudit {
            before_unix_ms: Some(u64::MAX)
        })
        .await
        .unwrap_err()
        .code,
        "invalid_input"
    );
    assert!(matches!(
        f.control(ControlRequest::ClearAudit {
            before_unix_ms: None
        })
        .await
        .unwrap(),
        ControlPayload::AuditCleared { deleted: 2 }
    ));
    assert!(matches!(
        f.control(ControlRequest::ListAudit {
            cursor: None,
            limit: 10,
            agent_id: None,
            app_id: None,
            function_id: None,
            outcome: None,
        })
        .await
        .unwrap(),
        ControlPayload::Audit { records, next_cursor: None } if records.is_empty()
    ));
    f.shutdown().await;
}

#[tokio::test]
async fn revoke_clears_session_and_once_permissions() {
    let f = Fixture::new().await;
    let _app = f.connect_app().await;
    for decision in [ConsentDecision::Once, ConsentDecision::Session] {
        let id = f.pending().await;
        f.control(ControlRequest::Decide {
            request_id: id,
            decision,
        })
        .await
        .unwrap();
        f.control(ControlRequest::RevokePermission {
            agent_id: f.agent.id.clone(),
            app_id: f.app.id.clone(),
            function_id: "echo".into(),
        })
        .await
        .unwrap();
        assert_eq!(
            f.request(&f.agent, f.session, invoke())
                .await
                .unwrap_err()
                .code,
            "permission_required"
        );
    }
    f.shutdown().await;
}

#[tokio::test]
async fn second_daemon_does_not_unlink_live_socket() {
    let f = Fixture::new().await;
    let second = Broker::new(f.config.clone()).unwrap();
    let result = timeout(
        Duration::from_millis(200),
        second.run_until(std::future::pending()),
    )
    .await;
    assert!(
        matches!(result, Ok(Err(_))),
        "second daemon must refuse a live socket"
    );
    f.request(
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
    f.shutdown().await;
}

#[tokio::test]
async fn shutdown_closes_registered_connections() {
    let f = Fixture::new().await;
    let mut app = f.connect_app().await;
    f.shutdown().await;
    assert!(
        timeout(Duration::from_millis(200), app.next())
            .await
            .expect("shutdown leaked a connection")
            .is_err()
    );
}

#[tokio::test]
async fn shutdown_does_not_unlink_a_foreign_replacement_at_the_socket_path() {
    for replacement_socket in [false, true] {
        let mut f = Fixture::new().await;
        std::fs::remove_file(&f.config.socket_path).unwrap();
        let _replacement = if replacement_socket {
            Some(tokio::net::UnixListener::bind(&f.config.socket_path).unwrap())
        } else {
            std::fs::write(&f.config.socket_path, b"preserve user data").unwrap();
            None
        };
        f.stop.take().unwrap().send(()).unwrap();
        timeout(Duration::from_secs(2), &mut f.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if replacement_socket {
            assert!(UnixStream::connect(&f.config.socket_path).await.is_ok());
        } else {
            assert_eq!(
                std::fs::read(&f.config.socket_path).unwrap(),
                b"preserve user data"
            );
        }
    }
}

#[tokio::test]
async fn schema_errors_never_echo_argument_or_result_values() {
    let f = Fixture::new().await;
    let _app = f.connect_app().await;
    let mut op = invoke();
    if let AgentOperation::Invoke { arguments, .. } = &mut op {
        *arguments = json!({"value": {"S3CR3T":"private"}});
    }
    let error = f.request(&f.agent, f.session, op).await.unwrap_err();
    assert_eq!(error.code, "schema_validation_failed");
    assert!(!serde_json::to_string(&error).unwrap().contains("S3CR3T"));
    f.shutdown().await;
}

#[tokio::test]
async fn expired_call_and_client_eof_cancel_work_without_accepting_late_results() {
    let f = Fixture::new().await;
    let mut app = f.connect_app().await;
    f.allow();
    let id = Uuid::new_v4();
    let mut op = invoke();
    if let AgentOperation::Invoke { timeout_ms, .. } = &mut op {
        *timeout_ms = 50;
    }
    let mut call = f.begin(&f.agent, f.session, id, op).await;
    let old = invocation(&mut app).await;
    assert_eq!(
        response(&mut call).await.unwrap_err().code,
        "deadline_exceeded"
    );
    assert!(
        matches!(app.next().await.unwrap(), BrokerToApp::Cancel { invocation_id, .. } if invocation_id == old.invocation_id)
    );
    // Even reusing the agent request ID must not reuse the app invocation ID.
    let mut retry = f.begin(&f.agent, f.session, id, invoke()).await;
    let new = invocation(&mut app).await;
    assert_ne!(old.invocation_id, new.invocation_id);
    app.send_event(InvocationEvent::Completed {
        invocation_id: old.invocation_id,
        result: json!({"value":"stale"}),
    })
    .await
    .unwrap();
    app.send_event(InvocationEvent::Completed {
        invocation_id: new.invocation_id,
        result: json!({"value":"fresh"}),
    })
    .await
    .unwrap();
    assert!(
        matches!(response(&mut retry).await.unwrap(), AgentPayload::Invocation { result, .. } if result["value"] == "fresh")
    );
    let call = f.begin(&f.agent, f.session, Uuid::new_v4(), invoke()).await;
    let active = invocation(&mut app).await;
    drop(call);
    assert!(
        matches!(timeout(Duration::from_secs(1), app.next()).await.unwrap().unwrap(), BrokerToApp::Cancel { invocation_id, .. } if invocation_id == active.invocation_id)
    );
    f.shutdown().await;
}

#[tokio::test]
async fn revoked_credentials_cancel_live_work_and_cannot_reauthenticate() {
    for revoke_app in [false, true] {
        let f = Fixture::new().await;
        let mut app = f.connect_app().await;
        f.allow();
        let mut call = f.begin(&f.agent, f.session, Uuid::new_v4(), invoke()).await;
        invocation(&mut app).await;
        let revoked = if revoke_app { &f.app } else { &f.agent };
        f.control(ControlRequest::RevokeCredential {
            credential_id: revoked.id.clone(),
        })
        .await
        .unwrap();
        assert!(matches!(
            response(&mut call).await.unwrap_err().code.as_str(),
            "cancelled" | "app_unavailable"
        ));
        assert!(
            connect_authenticated(
                &f.config.socket_path,
                revoked,
                if revoke_app {
                    WireRole::App
                } else {
                    WireRole::Agent
                }
            )
            .await
            .is_err()
        );
        assert_eq!(
            f.store
                .persistent_permission(&f.agent.id, &f.app.id, "echo")
                .unwrap(),
            None
        );
        f.shutdown().await;
    }
}

#[tokio::test]
async fn changed_contract_invalidates_allow_but_preserves_deny() {
    let f = Fixture::new().await;
    let app = f.connect_app().await;
    f.allow();
    f.store
        .set_permission(&f.other.id, &f.app.id, "echo", false)
        .unwrap();
    drop(app);
    wait_for_no_apps(&f).await;
    let mut registration = registration();
    registration.functions[0].risk = FunctionRisk::Destructive;
    let _app = AppClient::connect(
        &AppClientConfig {
            socket_path: f.config.socket_path.clone(),
            credential_path: f.app_path.clone(),
        },
        registration,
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
    assert_eq!(
        f.request(&f.other, f.session, invoke())
            .await
            .unwrap_err()
            .code,
        "permission_denied"
    );
    f.shutdown().await;
}

#[tokio::test]
async fn invalid_consent_choice_keeps_pending_and_disconnect_discards_it() {
    let f = Fixture::new().await;
    let mut registration = registration();
    registration.functions[0].allowed_consent = vec![ConsentScope::Once];
    let app = AppClient::connect(
        &AppClientConfig {
            socket_path: f.config.socket_path.clone(),
            credential_path: f.app_path.clone(),
        },
        registration,
    )
    .await
    .unwrap();
    let id = f.pending().await;
    assert_eq!(
        f.control(ControlRequest::Decide {
            request_id: id,
            decision: ConsentDecision::Always
        })
        .await
        .unwrap_err()
        .code,
        "consent_scope_forbidden"
    );
    assert!(
        matches!(f.control(ControlRequest::ListPending).await.unwrap(), ControlPayload::Pending { requests } if requests.len() == 1 && requests[0].request_id == id)
    );
    drop(app);
    wait_for_no_apps(&f).await;
    assert_eq!(
        f.control(ControlRequest::Decide {
            request_id: id,
            decision: ConsentDecision::Once
        })
        .await
        .unwrap_err()
        .code,
        "request_not_found"
    );
    f.shutdown().await;
}

#[tokio::test]
async fn app_results_are_validated_and_nonterminal_events_do_not_complete_calls() {
    let f = Fixture::new().await;
    let mut app = f.connect_app().await;
    f.allow();
    for (result, code) in [
        (json!({"value":false}), "schema_validation_failed"),
        (json!({"value":"x".repeat(1024)}), "result_too_large"),
    ] {
        let mut call = f.begin(&f.agent, f.session, Uuid::new_v4(), invoke()).await;
        let id = invocation(&mut app).await.invocation_id;
        app.send_event(InvocationEvent::Accepted { invocation_id: id })
            .await
            .unwrap();
        app.send_event(InvocationEvent::Progress {
            invocation_id: id,
            completed: 0.5,
            message: None,
        })
        .await
        .unwrap();
        app.send_event(InvocationEvent::Completed {
            invocation_id: id,
            result,
        })
        .await
        .unwrap();
        assert_eq!(response(&mut call).await.unwrap_err().code, code);
    }
    f.shutdown().await;
}
