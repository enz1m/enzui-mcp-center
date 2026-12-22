use super::*;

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
