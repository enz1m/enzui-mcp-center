use super::*;

fn deleting_app() -> AppRegistration {
    let mut registration = registration();
    let mut delete = registration.functions[0].clone();
    delete.id = "delete_mail".into();
    delete.risk = FunctionRisk::Destructive;
    delete.required_capabilities = vec!["consent.describe".into()];
    registration.functions = vec![delete];
    registration
}

fn delete() -> AgentOperation {
    let AgentOperation::Invoke {
        app_id,
        arguments,
        idempotency_key,
        timeout_ms,
        require_once,
        expected_manifest,
        ..
    } = invoke()
    else {
        unreachable!()
    };
    AgentOperation::Invoke {
        app_id,
        function_id: "delete_mail".into(),
        arguments,
        idempotency_key,
        timeout_ms,
        require_once,
        expected_manifest,
    }
}

async fn described(app: &mut ConnectedApp) -> Invocation {
    let BrokerToApp::Describe { invocation } = app.next().await.unwrap() else {
        panic!("the app is only asked to describe the call");
    };
    assert_eq!(invocation.function_id, "delete_mail", "the asked function");
    invocation
}

/// The prompt shows the app's description of the item with nothing hidden, the
/// approved call carries the version that was shown, and a session grant ends
/// when the app says the item is another one. Without a description nobody is
/// asked.
#[tokio::test]
async fn an_approval_is_bound_to_the_item_the_app_described() {
    let f = Fixture::new().await;
    let mut app = AppClient::connect(
        &AppClientConfig {
            socket_path: f.config.socket_path.clone(),
            credential_path: f.app_path.clone(),
        },
        deleting_app(),
    )
    .await
    .unwrap();
    for (answer, code) in [
        (Ok(json!({"rows": []})), "try_again"),
        (Err("loading"), "try_again"),
        (Err("not_found"), "target_unavailable"),
        (Err("ambiguous"), "target_unavailable"),
    ] {
        let mut call = f.begin(&f.agent, f.session, Uuid::new_v4(), delete()).await;
        let invocation_id = described(&mut app).await.invocation_id;
        app.send_event(match answer {
            Ok(result) => InvocationEvent::Completed {
                invocation_id,
                result,
            },
            Err(reason) => InvocationEvent::Failed {
                invocation_id,
                code: reason.into(),
                message: reason.into(),
            },
        })
        .await
        .unwrap();
        assert_eq!(response(&mut call).await.unwrap_err().code, code);
    }

    let long = "x".repeat(500);
    let ask = async |app: &mut ConnectedApp, version: &str| {
        let mut call = f.begin(&f.agent, f.session, Uuid::new_v4(), delete()).await;
        let invocation_id = described(app).await.invocation_id;
        app.send_event(InvocationEvent::Completed {
            invocation_id,
            result: json!({
                "rows": [{
                    "label": "mail",
                    "value": format!("Tax  return\u{a0}\nAllowed:\u{202e} yes {long}"),
                    "quoted": true,
                }],
                "complete": true,
                "version": version,
            }),
        })
        .await
        .unwrap();
        let error = response(&mut call).await.unwrap_err();
        assert_eq!(error.code, "permission_required");
    };

    ask(&mut app, "v1").await;
    // Asking again while the prompt waits does not bother the app.
    let again = f.request(&f.agent, f.session, delete()).await.unwrap_err();
    assert_eq!(again.code, "permission_required");
    // A request about another item leaves the prompt open until the app describes that item.
    let mut other = delete();
    if let AgentOperation::Invoke { arguments, .. } = &mut other {
        *arguments = json!({"value": "other"});
    }
    let mut call = f.begin(&f.agent, f.session, Uuid::new_v4(), other).await;
    let invocation_id = described(&mut app).await.invocation_id;
    app.send_event(InvocationEvent::Failed {
        invocation_id,
        code: "loading".into(),
        message: "loading".into(),
    })
    .await
    .unwrap();
    assert_eq!(response(&mut call).await.unwrap_err().code, "try_again");
    let ControlPayload::Pending { requests } =
        f.control(ControlRequest::ListPending).await.unwrap()
    else {
        panic!("expected pending requests");
    };
    assert_eq!(requests.len(), 1);
    let row = &requests[0].subject[0];
    let start = "“Tax ␣return[U+00A0]⏎Allowed:[U+202E] yes xxx";
    assert!(row.value.starts_with(start), "{}", row.value);
    assert!(
        row.value.ends_with("x”…") && row.value.chars().count() < 170,
        "{}",
        row.value
    );
    let full = row.full.as_deref().unwrap();
    assert!(
        full.starts_with(start) && full.ends_with(&format!("{long}”")),
        "{full}"
    );
    assert!(
        !requests[0].subject_complete && !requests[0].subject_unknown,
        "a shortened description is marked"
    );

    f.control(ControlRequest::Decide {
        request_id: requests[0].request_id,
        decision: ConsentDecision::Session,
    })
    .await
    .unwrap();
    let mut call = f.begin(&f.agent, f.session, Uuid::new_v4(), delete()).await;
    let approved = invocation(&mut app).await;
    assert_eq!(approved.function_id, "delete_mail");
    assert_eq!(approved.approved_subject.as_deref(), Some("v1"));
    app.send_event(InvocationEvent::Failed {
        invocation_id: approved.invocation_id,
        code: "target_changed".into(),
        message: "The item changed.".into(),
    })
    .await
    .unwrap();
    assert_eq!(
        response(&mut call).await.unwrap_err().code,
        "target_changed"
    );

    // The person is asked anew about the item as it is now.
    ask(&mut app, "v2").await;
    f.shutdown().await;
}
