use super::*;
use crate::protocol::{AppMetadata, FunctionRisk};
use serde_json::json;

fn sample_registration() -> AppRegistration {
    AppRegistration {
        app: AppMetadata {
            id: "dev.enzim.Mail".to_owned(),
            name: "Mail".to_owned(),
            description: "Mail client".to_owned(),
            version: "1.0.0".to_owned(),
        },
        functions: vec![FunctionDescriptor {
            id: "list_emails".to_owned(),
            title: "List emails".to_owned(),
            description: "Lists bounded email summaries".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": { "limit": { "type": "integer", "maximum": 20 } },
                "required": ["limit"],
                "additionalProperties": false
            }),
            output_schema: json!({
                "type": "object",
                "properties": { "emails": { "type": "array" } },
                "required": ["emails"],
                "additionalProperties": false
            }),
            risk: FunctionRisk::SensitiveRead,
            allowed_consent: vec![ConsentScope::Once],
            required_capabilities: Vec::new(),
            supports_cancellation: true,
            supports_progress: false,
            max_result_bytes: 4096,
        }],
    }
}

#[test]
fn bounded_schema_profile_accepts_local_definitions_but_rejects_cycles_and_backtracking() {
    let schema = json!({"type":"object","properties":{"item":{"$ref":"#/$defs/Item"}},"$defs":{"Item":{"type":"string","pattern":"^[a-z]+$"}}});
    assert!(
        compile_schema(&schema)
            .unwrap()
            .is_valid(&json!({"item":"abc"}))
    );
    for schema in [
        json!({"type":"object","$ref":"#"}),
        json!({"type":"object","$defs":{"A":{"$ref":"#/$defs/B"},"B":{"$ref":"#/$defs/A"}},"properties":{"item":{"$ref":"#/$defs/A"}}}),
        json!({"type":"object","properties":{"item":{"type":"string","pattern":"(a+)\\1"}}}),
    ] {
        assert!(compile_schema(&schema).is_err());
    }
}

#[test]
fn uri_escaped_reference_aliases_cannot_bypass_the_pointer_cycle_check() {
    // Raw JSON Pointer lookup sees the harmless `%61` key, while URI
    // fragment decoding resolves to `a`, whose reference is recursive.
    let schema = json!({"type":"object","$defs":{"%61":true,"a":{"$ref":"#/$defs/%61"}},"properties":{"item":{"$ref":"#/$defs/a"}}});
    assert!(compile_schema(&schema).is_err());
    let schema = json!({"type":"object","$defs":{"A/B~C":{"type":"string"}},"properties":{"item":{"$ref":"#/$defs/A~1B~0C"}}});
    assert!(
        compile_schema(&schema)
            .unwrap()
            .is_valid(&json!({"item":"valid"}))
    );
}

#[test]
fn compact_reference_dags_cannot_expand_exponentially() {
    let mut definitions = serde_json::Map::new();
    definitions.insert("N000".into(), json!({"type":"object"}));
    for index in 1..20 {
        let reference = json!({"$ref":format!("#/$defs/N{:03}", index - 1)});
        definitions.insert(
            format!("N{index:03}"),
            json!({"allOf":[reference, reference]}),
        );
    }
    let schema = json!({"type":"object","$defs":definitions,"$ref":"#/$defs/N019"});
    assert!(compile_schema(&schema).is_err());
}

#[test]
fn stale_guard_cannot_cancel_a_replacement_using_the_same_request_id() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let broker = Broker::new(BrokerConfig {
        socket_path: dir.path().join("socket"),
        database_path: dir.path().join("db"),
    })
    .unwrap();
    let request_id = Uuid::new_v4();
    let old_id = Uuid::new_v4();
    let new_id = Uuid::new_v4();
    let (sender, mut receiver) = mpsc::channel(4);
    let (result_sender, mut result_receiver) = oneshot::channel();
    broker.state.invocations.lock().unwrap().insert(
        request_id,
        PendingInvocation {
            target_rule: None,
            invocation_id: new_id,
            app_id: "app".into(),
            function_id: "function".into(),
            connection_id: Uuid::new_v4(),
            agent_id: "agent".into(),
            session_id: Uuid::new_v4(),
            app_sender: sender,
            result_sender,
        },
    );
    drop(InvocationGuard {
        state: Arc::clone(&broker.state),
        id: request_id,
        app_invocation_id: old_id,
    });
    assert!(
        broker
            .state
            .invocations
            .lock()
            .unwrap()
            .contains_key(&request_id)
    );
    assert!(receiver.try_recv().is_err());
    assert!(matches!(
        result_receiver.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    drop(InvocationGuard {
        state: Arc::clone(&broker.state),
        id: request_id,
        app_invocation_id: new_id,
    });
    assert!(
        !broker
            .state
            .invocations
            .lock()
            .unwrap()
            .contains_key(&request_id)
    );
    assert!(
        matches!(receiver.try_recv().unwrap(), BrokerToApp::Cancel { invocation_id, .. } if invocation_id == new_id)
    );
    assert!(matches!(
        result_receiver.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    ));
}

struct ConsentFixture {
    _directory: tempfile::TempDir,
    broker: Broker,
    peer: AuthenticatedPeer,
    app: RegisteredApp,
    _receiver: mpsc::Receiver<BrokerToApp>,
}

async fn consent_fixture(contract: AppRegistration) -> ConsentFixture {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(env!("CARGO_MANIFEST_DIR"))
        .unwrap();
    let broker = Broker::new(BrokerConfig {
        socket_path: directory.path().join("center.sock"),
        database_path: directory.path().join("center.db"),
    })
    .unwrap();
    let agent = crate::crypto::make_credential(
        crate::protocol::CredentialKind::Agent,
        "consent-agent",
        "Consent agent",
    );
    let app = crate::crypto::make_credential(
        crate::protocol::CredentialKind::App,
        &contract.app.id,
        "Mail",
    );
    broker.state.store.enroll(&agent).unwrap();
    broker.state.store.enroll(&app).unwrap();
    let peer = AuthenticatedPeer {
        credential_id: agent.id.clone(),
        display_name: agent.display_name.clone(),
        role: WireRole::Agent,
        secret_digest: Sha256::digest(agent.secret_bytes().unwrap()).into(),
        wire_version: 2,
    };
    let validators = validate_registration(&contract).unwrap();
    let (sender, receiver) = mpsc::channel(8);
    let (disconnect, _) = watch::channel(false);
    let registered = RegisteredApp {
        connection_id: Uuid::new_v4(),
        wire_version: 2,
        enrolled_name: app.display_name.clone(),
        secret_digest: Sha256::digest(app.secret_bytes().unwrap()).into(),
        registration: Arc::new(contract),
        sender,
        disconnect,
        validators: Arc::new(validators),
    };
    broker
        .state
        .apps
        .write()
        .await
        .insert(app.id.clone(), registered.clone());
    ConsentFixture {
        _directory: directory,
        broker,
        peer,
        app: registered,
        _receiver: receiver,
    }
}

impl ConsentFixture {
    fn authorize(&self, session: Uuid, arguments: &Value) -> Result<(), BrokerError> {
        self.broker.authorize(
            Uuid::new_v4(),
            &self.peer,
            session,
            &self.app,
            &self.app.registration.functions[0],
            &arguments_digest(arguments),
            arguments_preview(arguments),
            true,
            false,
            None,
        )
    }

    fn approve(&self, error: BrokerError, decision: ConsentDecision) {
        assert_eq!(error.code, "permission_required");
        let request_id = error.details["request_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        self.broker.decide(request_id, decision).unwrap();
    }
}

#[tokio::test]
async fn once_grant_covers_only_the_arguments_that_were_approved() {
    let fixture = consent_fixture(sample_registration()).await;
    let session = Uuid::new_v4();
    let approved = json!({"limit":1,"folder":{"name":"inbox","id":7}});
    fixture.approve(
        fixture.authorize(session, &approved).unwrap_err(),
        ConsentDecision::Once,
    );
    let pending = fixture.broker.policy().unwrap().pending.len();
    assert_eq!(pending, 0);
    let other = json!({"limit":20,"folder":{"name":"inbox","id":7}});
    let error = fixture.authorize(session, &other).unwrap_err();
    assert_eq!(error.code, "permission_required");
    let requests = fixture
        .broker
        .policy()
        .unwrap()
        .pending
        .values()
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].arguments_sha256, Some(arguments_digest(&other)));
    // Key order is not part of the approved call; the grant is single-use.
    fixture
        .authorize(
            session,
            &json!({"folder":{"id":7,"name":"inbox"},"limit":1}),
        )
        .unwrap();
    assert_eq!(
        fixture.authorize(session, &approved).unwrap_err().code,
        "permission_required"
    );
    fixture.authorize(session, &json!({"limit":3})).unwrap_err();
    let requests = fixture
        .broker
        .policy()
        .unwrap()
        .pending
        .values()
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].arguments_sha256,
        Some(arguments_digest(&json!({"limit":3})))
    );
    let serialized = serde_json::to_value(&requests[0]).unwrap();
    assert_eq!(
        serialized["arguments_sha256"],
        json!(arguments_digest(&json!({"limit":3})))
    );
}

#[tokio::test]
async fn session_grants_bind_arguments_only_for_destructive_functions() {
    let mut contract = sample_registration();
    contract.functions[0].allowed_consent = vec![ConsentScope::Once, ConsentScope::Session];
    let fixture = consent_fixture(contract.clone()).await;
    let session = Uuid::new_v4();
    fixture.approve(
        fixture.authorize(session, &json!({"limit":1})).unwrap_err(),
        ConsentDecision::Session,
    );
    fixture.authorize(session, &json!({"limit":1})).unwrap();
    fixture.authorize(session, &json!({"limit":2})).unwrap();

    contract.functions[0].risk = FunctionRisk::Destructive;
    let fixture = consent_fixture(contract).await;
    fixture.approve(
        fixture.authorize(session, &json!({"limit":1})).unwrap_err(),
        ConsentDecision::Session,
    );
    fixture.authorize(session, &json!({"limit":1})).unwrap();
    fixture.authorize(session, &json!({"limit":1})).unwrap();
    assert_eq!(
        fixture
            .authorize(session, &json!({"limit":2}))
            .unwrap_err()
            .code,
        "permission_required"
    );
}

fn pending_consent(request_id: Uuid) -> PendingConsent {
    PendingConsent {
        request_id,
        agent_id: "agent".into(),
        agent_name: "Agent".into(),
        session_id: Uuid::new_v4(),
        app_id: "dev.enzim.Mail".into(),
        app_name: "Mail".into(),
        function_id: "send".into(),
        function_title: "Send".into(),
        function_description: "Send a message".into(),
        risk: FunctionRisk::Mutating,
        allowed_consent: vec![ConsentScope::Once],
        created_unix_ms: now_unix_ms(),
        arguments_sha256: None,
        arguments_preview: None,
        app_grants: Vec::new(),
        new_function: false,
        subject: Vec::new(),
        subject_complete: false,
        subject_unknown: false,
        subject_version: None,
    }
}

fn pending_reply(result: Result<ControlPayload, BrokerError>) -> (Vec<Uuid>, u64) {
    match result {
        Ok(ControlPayload::PendingVersion { requests, version }) => (
            requests.iter().map(|request| request.request_id).collect(),
            version,
        ),
        other => panic!("unexpected wait_pending reply {other:?}"),
    }
}

#[tokio::test]
async fn wait_pending_answers_a_changed_set_at_once_and_otherwise_waits_for_the_change() {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let broker = Broker::new(BrokerConfig {
        socket_path: directory.path().join("center.sock"),
        database_path: directory.path().join("center.db"),
    })
    .unwrap();
    let wait = |since| {
        broker.process_control(ControlRequest::WaitPending {
            since,
            timeout_ms: 5_000,
        })
    };

    let (requests, empty) = pending_reply(wait(None).await);
    assert!(requests.is_empty());

    let id = Uuid::new_v4();
    let adder = broker.clone();
    let started = std::time::Instant::now();
    let add = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        adder
            .policy()
            .unwrap()
            .pending
            .insert(id, pending_consent(id));
    });
    let (requests, with_one) = pending_reply(wait(Some(empty)).await);
    add.await.unwrap();
    assert_eq!(requests, vec![id]);
    assert!(
        started.elapsed() >= Duration::from_millis(150),
        "returned before the change"
    );
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "the change did not end the wait"
    );
    assert_ne!(with_one, empty);

    let remover = broker.clone();
    let remove = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        remover.policy().unwrap().pending.remove(&id);
    });
    let (requests, version) = pending_reply(wait(Some(with_one)).await);
    remove.await.unwrap();
    assert!(requests.is_empty());
    assert_eq!(version, empty);
    let started = std::time::Instant::now();
    let (requests, _) = pending_reply(wait(Some(with_one)).await);
    assert!(requests.is_empty());
    assert!(started.elapsed() < Duration::from_millis(100));
}

#[tokio::test]
async fn only_matching_installed_workers_keep_chat_consent_after_exit() {
    for trusted in [false, true] {
        let mut contract = sample_registration();
        contract.functions[0].allowed_consent = vec![ConsentScope::Once, ConsentScope::Session];
        let mut fixture = consent_fixture(contract).await;
        let app = &fixture.app;
        let id = app.registration.app.id.clone();
        let mut entry = crate::installed::InstalledApp {
            registration: Arc::clone(&app.registration),
            validators: Arc::clone(&app.validators),
            unit: format!("enzui-agent-{id}.service"),
            secret_digest: app.secret_digest,
        };
        if !trusted {
            entry.secret_digest[0] ^= 1;
        }
        fixture.broker = fixture.broker.with_installed_apps(vec![]).unwrap();
        *fixture
            .broker
            .installed
            .as_ref()
            .unwrap()
            .apps
            .lock()
            .unwrap() = Arc::new(BTreeMap::from([(id.clone(), entry)]));
        let session = Uuid::new_v4();
        let args = json!({"limit":1});
        fixture.approve(
            fixture.authorize(session, &args).unwrap_err(),
            ConsentDecision::Session,
        );
        let waiting = Uuid::new_v4();
        let once = Uuid::new_v4();
        let before = fixture.authorize(waiting, &args).unwrap_err();
        fixture.approve(
            fixture.authorize(once, &args).unwrap_err(),
            ConsentDecision::Once,
        );
        fixture.broker.remove_app(&id, app.connection_id).await;
        let after = fixture.authorize(waiting, &args).unwrap_err();
        assert_eq!(
            before.details["request_id"] == after.details["request_id"],
            trusted
        );
        assert_eq!(fixture.authorize(once, &args).is_ok(), trusted);
        assert!(fixture.authorize(once, &args).is_err());
        assert_eq!(fixture.authorize(session, &args).is_ok(), trusted);
        assert!(fixture.authorize(Uuid::new_v4(), &args).is_err());
    }
}

#[tokio::test]
async fn settings_launch_grants_are_never_function_wide() {
    for decision in [ConsentDecision::Session, ConsentDecision::Always] {
        let mut contract = sample_registration();
        contract.app.id = "dev.enzim.Settings".into();
        let f = &mut contract.functions[0];
        f.id = "desktop.open".into();
        f.risk = crate::protocol::FunctionRisk::Mutating;
        f.allowed_consent = vec![ConsentScope::Once];
        f.required_capabilities = vec!["consent.exact-target".into()];
        let fixture = consent_fixture(contract).await;
        let session = Uuid::new_v4();
        let calendar = json!({"app":"Calendar"});
        fixture.approve(fixture.authorize(session, &calendar).unwrap_err(), decision);
        fixture
            .authorize(session, &json!({"app":"Calendar","folder":""}))
            .unwrap();
        assert_eq!(
            fixture.authorize(Uuid::new_v4(), &calendar).is_ok(),
            decision == ConsentDecision::Always
        );
        assert!(fixture.authorize(session, &json!({"app":"Mail"})).is_err());
        let docs = json!({"app":"Files","folder":"Documents"});
        fixture.approve(fixture.authorize(session, &docs).unwrap_err(), decision);
        fixture.authorize(session, &docs).unwrap();
        assert!(
            fixture
                .authorize(session, &json!({"app":"Files","folder":"Downloads"}))
                .is_err()
        );
        if decision == ConsentDecision::Always {
            let store = &fixture.broker.state.store;
            let rules = store.list_permissions().unwrap();
            assert_eq!(rules.len(), 2);
            let id = &rules
                .iter()
                .find(|r| r.function_id.ends_with("#Calendar"))
                .unwrap()
                .function_id;
            store
                .revoke_permission(&fixture.peer.credential_id, "dev.enzim.Settings", id)
                .unwrap();
            assert!(fixture.authorize(session, &calendar).is_err());
            fixture.authorize(session, &docs).unwrap();
            store
                .observe_contracts(
                    "dev.enzim.Settings",
                    &[crate::store::Contract {
                        function_id: "desktop.open".into(),
                        digest: "new".into(),
                        required: None,
                    }],
                )
                .unwrap();
            assert!(fixture.authorize(session, &docs).is_err());
        }
    }
}

#[tokio::test]
async fn outside_content_can_require_once_despite_an_existing_allow() {
    let mut contract = sample_registration();
    contract.functions[0].allowed_consent = vec![ConsentScope::Once, ConsentScope::Always];
    let fixture = consent_fixture(contract).await;
    let session = Uuid::new_v4();
    let args = json!({"limit":1});
    fixture.approve(
        fixture.authorize(session, &args).unwrap_err(),
        ConsentDecision::Always,
    );
    fixture.authorize(session, &args).unwrap();
    let review = || {
        fixture.broker.authorize(
            Uuid::new_v4(),
            &fixture.peer,
            session,
            &fixture.app,
            &fixture.app.registration.functions[0],
            &arguments_digest(&args),
            arguments_preview(&args),
            true,
            true,
            None,
        )
    };
    let error = review().unwrap_err();
    assert_eq!(error.details["allowed_consent"], json!(["once"]));
    fixture.approve(error, ConsentDecision::Once);
    review().unwrap();
    assert!(review().is_err());
}

#[test]
fn remembered_actions_have_distinct_visible_subjects() {
    for (app, function, a, b) in [
        (
            "Files",
            "open_folder",
            json!({"parent":"~/Work","name":"Notes"}),
            json!({"parent":"~/Home","name":"Notes"}),
        ),
        (
            "Text",
            "read_document",
            json!({"document_id":"Notes · 1"}),
            json!({"document_id":"Notes · 2"}),
        ),
        (
            "Text",
            "switch_document",
            json!({"document_id":"A"}),
            json!({"document_id":"B"}),
        ),
        (
            "Settings",
            "settings.change",
            json!({"id":"notifications/dnd","value":true}),
            json!({"id":"notifications/dnd","value":false}),
        ),
        (
            "Mail",
            "list_messages",
            json!({"mailbox":"inbox"}),
            json!({"mailbox":"sent"}),
        ),
        (
            "Calendar",
            "list_events",
            json!({"from":"2026-01-01","to":"2026-01-02"}),
            json!({"from":"2026-01-01","to":"2026-01-03"}),
        ),
    ] {
        let rule = |args: &Value| {
            target::rule(
                &format!("dev.enzim.{app}"),
                function,
                arguments_preview(args).as_deref(),
            )
            .unwrap()
        };
        let (first, second) = (rule(&a), rule(&b));
        assert_ne!(first.splitn(3, '#').nth(2), second.splitn(3, '#').nth(2));
        if function == "list_messages" {
            assert_eq!(first, rule(&json!({"mailbox":"inbox","offset":20})));
        }
    }
    assert!(
        target::rule(
            "dev.enzim.Files",
            "open_folder",
            Some(r#"{"name":"Notes"}"#)
        )
        .is_none()
    );
}

#[tokio::test]
async fn an_edit_is_fully_reviewable_or_refused() {
    let fixture = consent_fixture(sample_registration()).await;
    let session = Uuid::new_v4();
    let long = json!({"text":format!("{}END","é".repeat(8000))});
    let error = fixture.authorize(session, &long).unwrap_err();
    assert_eq!(error.code, "permission_required");
    let policy = fixture.broker.policy().unwrap();
    let shown = policy
        .pending
        .values()
        .next()
        .unwrap()
        .arguments_preview
        .as_deref()
        .unwrap();
    assert_eq!(serde_json::from_str::<Value>(shown).unwrap(), long);
    drop(policy);
    assert_eq!(
        fixture
            .authorize(
                session,
                &json!({"text":"x".repeat(ARGUMENTS_PREVIEW_LIMIT+1)})
            )
            .unwrap_err()
            .code,
        "invalid_arguments"
    );
}

#[test]
fn browser_grants_never_follow_tab_ids_or_store_query_strings() {
    let rule = |s: &str| target::rule("dev.enzim.Browser", "new_page", Some(s));
    assert_ne!(
        rule(r#"{"url":"https://example.com/a"}"#),
        rule(r#"{"url":"https://example.com/b"}"#)
    );
    assert!(rule(r#"{"url":"https://example.com/?private"}"#).is_none());
    assert!(target::specific("dev.enzim.Browser", "take_snapshot"));
    assert!(
        target::rule(
            "dev.enzim.Browser",
            "take_snapshot",
            Some(r#"{"page_id":1}"#)
        )
        .is_none()
    );
}

#[tokio::test]
async fn an_app_grant_covers_its_kind_until_revoked_and_never_grows_by_itself() {
    use crate::protocol::AppGrant::{Change, Everything, Look};
    let mut contract = sample_registration();
    contract.app.id = "dev.enzim.Calendar".into();
    let mut create = contract.functions[0].clone();
    create.id = "create_event".into();
    create.risk = FunctionRisk::Mutating;
    create.allowed_consent = vec![ConsentScope::Once, ConsentScope::Always];
    let mut delete = create.clone();
    delete.id = "delete_event".into();
    delete.risk = FunctionRisk::Destructive;
    delete.allowed_consent = vec![ConsentScope::Once];
    let mut invite = delete.clone();
    invite.id = "send_invitation".into();
    invite.risk = FunctionRisk::ExternalSideEffect;
    contract.functions = vec![create, delete, invite];
    let fixture = consent_fixture(contract.clone()).await;
    let store = &fixture.broker.state.store;
    let app_id = contract.app.id.clone();
    store
        .observe_contracts(&app_id, &contracts(&contract).unwrap())
        .unwrap();
    // Every call is made as after outside content.
    let call = |index: usize, limit: u32| {
        let args = json!({"limit":limit});
        fixture.broker.authorize(
            Uuid::new_v4(),
            &fixture.peer,
            Uuid::new_v4(),
            &fixture.app,
            &fixture.app.registration.functions[index],
            &arguments_digest(&args),
            arguments_preview(&args),
            true,
            true,
            None,
        )
    };
    let offered = |error: &BrokerError| {
        let id: Uuid = error.details["request_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        fixture.broker.policy().unwrap().pending[&id]
            .app_grants
            .clone()
    };

    let error = call(0, 1).unwrap_err();
    assert_eq!(offered(&error), [Change, Everything]);
    fixture.approve(error, ConsentDecision::AppChange);
    call(0, 2).unwrap();
    assert_eq!(offered(&call(1, 1).unwrap_err()), [Everything]);

    contract.functions[1].risk = FunctionRisk::Mutating;
    contract.functions[1].allowed_consent = vec![ConsentScope::Once, ConsentScope::Always];
    let relaxed = contracts(&contract).unwrap();
    store.observe_contracts(&app_id, &relaxed).unwrap();
    assert_eq!(
        store
            .app_grant(&fixture.peer.credential_id, &app_id, "delete_event")
            .unwrap(),
        Some((Change, true))
    );

    let set = |grant| ControlRequest::SetAppGrant {
        agent_id: fixture.peer.credential_id.clone(),
        app_id: app_id.clone(),
        grant,
    };
    fixture
        .broker
        .process_control(set(Some(Everything)))
        .await
        .unwrap();
    call(1, 1).unwrap();
    assert!(offered(&call(2, 1).unwrap_err()).is_empty());
    fixture
        .broker
        .process_control(set(Some(Look)))
        .await
        .unwrap();
    assert!(call(0, 3).is_err());
    fixture.broker.process_control(set(None)).await.unwrap();
    assert!(store.list_permissions().unwrap().is_empty());

    contract.functions[0].id = "click".into();
    assert_eq!(
        grants::required("dev.enzim.Browser", &contract.functions[0]),
        None
    );
}
