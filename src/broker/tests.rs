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
fn validates_registration_and_values() {
    let registration = sample_registration();
    validate_registration(&registration).unwrap();
    let schema = &registration.functions[0].input_schema;
    assert!(validate_value(schema, &json!({ "limit": 10 }), "arguments").is_ok());
    assert!(validate_value(schema, &json!({ "limit": 21 }), "arguments").is_err());
    assert!(
        validate_value(
            schema,
            &json!({ "limit": 10, "body": "secret" }),
            "arguments"
        )
        .is_err()
    );
}

#[test]
fn rejects_duplicate_and_non_object_schemas() {
    let mut registration = sample_registration();
    registration
        .functions
        .push(registration.functions[0].clone());
    assert!(validate_registration(&registration).is_err());

    let mut registration = sample_registration();
    registration.functions[0].output_schema = json!({ "type": "array" });
    assert!(validate_registration(&registration).is_err());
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
fn cached_reference_chains_cannot_hide_expanded_schema_depth() {
    let mut definitions = serde_json::Map::new();
    definitions.insert("N000".into(), json!({"type":"string"}));
    for index in 1..128 {
        definitions.insert(
            format!("N{index:03}"),
            json!({"$ref":format!("#/$defs/N{:03}", index - 1)}),
        );
    }
    let schema =
        json!({"type":"object","$defs":definitions,"properties":{"value":{"$ref":"#/$defs/N127"}}});
    assert!(compile_schema(&schema).is_err());
}

#[test]
fn schema_reference_profile_rejects_nested_resource_identifiers() {
    // A nested resource gives fragment references a separate resolution root.
    for schema in [
        json!({"type":"object","$defs":{"safe":true,"nested":{"$id":"urn:nested","$defs":{"safe":{"$ref":"#/$defs/safe"}},"$ref":"#/$defs/safe"}},"properties":{"item":{"$ref":"#/$defs/nested"}}}),
        json!({"$schema":"http://json-schema.org/draft-04/schema#","type":"object","properties":{"item":{"id":"urn:nested","type":"string"}}}),
        json!({"type":"object","default":{"$id":"urn:nested","type":"object"},"$ref":"#/default"}),
    ] {
        assert!(compile_schema(&schema).is_err());
    }
    let schema = json!({"$id":"urn:root","type":"object","properties":{"id":{"type":"string"},"$id":{"type":"string"}},"default":{"id":"example","$id":"data, not a schema resource"}});
    assert!(
        compile_schema(&schema)
            .unwrap()
            .is_valid(&json!({"id":"example"}))
    );
}

#[test]
fn object_value_contract_cannot_be_overridden_by_draft7_ref_siblings() {
    let schema = json!({"$schema":"http://json-schema.org/draft-07/schema#","type":"object","definitions":{"value":{"type":"string"}},"$ref":"#/definitions/value"});
    let validator = compile_schema(&schema).unwrap();
    assert!(validate_compiled(&validator, &json!("not an object"), "arguments").is_err());
    assert!(validate_compiled(&validator, &json!("not an object"), "app result").is_err());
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
fn registration_count_schema_bytes_and_result_limits_have_positive_boundaries() {
    let descriptor = sample_registration().functions.remove(0);
    let mut registration = sample_registration();
    registration.functions = (0..MAX_FUNCTIONS_PER_APP)
        .map(|index| {
            let mut function = descriptor.clone();
            function.id = format!("function_{index}");
            function
        })
        .collect();
    assert!(validate_registration(&registration).is_ok());
    let mut extra = descriptor;
    extra.id = "one_more".into();
    registration.functions.push(extra);
    assert_eq!(
        validate_registration(&registration)
            .unwrap_err()
            .to_string(),
        "app registers too many functions"
    );
    let mut registration = sample_registration();
    registration.functions[0].max_result_bytes = MAX_RESULT_BYTES;
    assert!(validate_registration(&registration).is_ok());
    registration.functions[0].max_result_bytes = 0;
    assert!(validate_registration(&registration).is_err());
    let schema = json!({"type":"object","description":"x".repeat(MAX_SCHEMA_BYTES)});
    assert_eq!(
        validate_schema(&schema, "input schema")
            .unwrap_err()
            .to_string(),
        "input schema exceeds the size limit"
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

#[tokio::test]
async fn full_commit_ledger_refuses_before_once_consumption_or_dispatch() {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let broker = Broker::new(BrokerConfig {
        socket_path: directory.path().join("center.sock"),
        database_path: directory.path().join("center.db"),
    })
    .unwrap();
    let agent = crate::crypto::make_credential(
        crate::protocol::CredentialKind::Agent,
        "quota-agent",
        "Quota agent",
    );
    let app = crate::crypto::make_credential(
        crate::protocol::CredentialKind::App,
        "dev.enzim.Mail",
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
    let mut contract = sample_registration();
    contract.functions[0].risk = FunctionRisk::Mutating;
    let validators = validate_registration(&contract).unwrap();
    let connection_id = Uuid::new_v4();
    let (sender, mut receiver) = mpsc::channel(8);
    let (disconnect, _) = watch::channel(false);
    broker.state.apps.write().await.insert(
        app.id.clone(),
        RegisteredApp {
            connection_id,
            wire_version: 3,
            enrolled_name: app.display_name.clone(),
            secret_digest: Sha256::digest(app.secret_bytes().unwrap()).into(),
            registration: Arc::new(contract),
            sender,
            disconnect,
            validators: Arc::new(validators),
        },
    );
    let session = Uuid::new_v4();
    let key = SessionPermissionKey {
        permission: PermissionKey {
            agent_id: agent.id.clone(),
            app_id: app.id.clone(),
            function_id: "list_emails".into(),
        },
        session_id: session,
        arguments: Some(arguments_digest(&json!({"limit":1}))),
    };
    broker
        .state
        .policy
        .lock()
        .unwrap()
        .once
        .insert(key.clone(), 1);
    {
        let mut ledger = broker.state.commits.lock().unwrap();
        for _ in 0..crate::commit_reports::MAX_COMMIT_IDENTITIES {
            ledger
                .admit(
                    CommitIdentity {
                        invocation_id: Uuid::new_v4(),
                        request_id: Uuid::new_v4(),
                        agent_id: agent.id.clone(),
                        app_id: app.id.clone(),
                        function_id: "list_emails".into(),
                        session_id: session,
                    },
                    connection_id,
                    std::time::Instant::now(),
                )
                .unwrap();
        }
    }
    let error = broker
        .invoke(
            Uuid::new_v4(),
            &peer,
            session,
            &app.id,
            "list_emails",
            json!({"limit":1}),
            None,
            1000,
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "broker_busy");
    assert_eq!(broker.state.policy.lock().unwrap().once.get(&key), Some(&1));
    assert!(receiver.try_recv().is_err());
    assert!(
        broker
            .state
            .store
            .list_audit(None, 100, None, None, None, None)
            .unwrap()
            .0
            .iter()
            .all(|row| row.outcome != AuditOutcome::Dispatched)
    );
}

struct ConsentFixture {
    _directory: tempfile::TempDir,
    broker: Broker,
    peer: AuthenticatedPeer,
    app: RegisteredApp,
    receiver: mpsc::Receiver<BrokerToApp>,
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
        receiver,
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

#[test]
fn argument_digest_ignores_key_order_but_not_values() {
    let digest = arguments_digest(&json!({"a":1,"b":{"c":[1,{"e":2,"d":"x"}]}}));
    assert_eq!(
        digest,
        arguments_digest(&json!({"b":{"c":[1,{"d":"x","e":2}]},"a":1}))
    );
    assert_ne!(
        digest,
        arguments_digest(&json!({"a":1,"b":{"c":[{"d":"x","e":2},1]}}))
    );
    assert_ne!(
        digest,
        arguments_digest(&json!({"a":2,"b":{"c":[1,{"e":2,"d":"x"}]}}))
    );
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
async fn a_consent_request_shows_the_arguments_it_is_for() {
    let fixture = consent_fixture(sample_registration()).await;
    let session = Uuid::new_v4();
    let call = json!({"limit": 3, "folder": {"name": "inbox"}});
    fixture.authorize(session, &call).unwrap_err();
    let request = fixture
        .broker
        .policy()
        .unwrap()
        .pending
        .values()
        .next()
        .cloned()
        .unwrap();
    let preview = request.arguments_preview.clone().expect("a preview");
    assert!(
        preview.contains("\"limit\": 3") && preview.contains("\"inbox\""),
        "{preview}"
    );
    assert_eq!(
        serde_json::to_value(&request).unwrap()["arguments_preview"],
        json!(preview)
    );
    let long = json!({"text": "x".repeat(20_000)});
    let preview = arguments_preview(&long).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&preview).unwrap(), long);
    assert_eq!(arguments_preview(&json!({})), None);
}

#[tokio::test]
async fn a_declined_call_does_not_reopen_the_prompt_at_once() {
    let fixture = consent_fixture(sample_registration()).await;
    let session = Uuid::new_v4();
    let call = json!({"limit": 1});
    fixture.approve(
        fixture.authorize(session, &call).unwrap_err(),
        ConsentDecision::Deny,
    );
    let retry = fixture.authorize(session, &call).unwrap_err();
    assert_eq!(retry.code, "permission_denied");
    assert!(fixture.broker.policy().unwrap().pending.is_empty());
    assert_eq!(
        fixture
            .authorize(session, &json!({"limit": 2}))
            .unwrap_err()
            .code,
        "permission_required"
    );
    assert_eq!(
        fixture.authorize(Uuid::new_v4(), &call).unwrap_err().code,
        "permission_required"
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

#[tokio::test]
async fn oversized_app_message_is_refused_before_consuming_consent() {
    let mut contract = sample_registration();
    contract.functions[0].input_schema = json!({"type": "object"});
    let mut fixture = consent_fixture(contract).await;
    let session = Uuid::new_v4();
    // Fits an agent frame, but not once the broker adds its invocation envelope.
    let arguments = json!({"text": "x".repeat(MAX_FRAME_BYTES - 32)});
    // A new review of this size is refused. Seed an exact grant directly
    // to exercise the separate, later transport boundary.
    assert_eq!(
        fixture.authorize(session, &arguments).unwrap_err().code,
        "invalid_arguments"
    );
    fixture.broker.policy().unwrap().once.insert(
        SessionPermissionKey {
            permission: PermissionKey {
                agent_id: fixture.peer.credential_id.clone(),
                app_id: "dev.enzim.Mail".into(),
                function_id: "list_emails".into(),
            },
            session_id: session,
            arguments: Some(arguments_digest(&arguments)),
        },
        1,
    );
    let error = fixture
        .broker
        .invoke(
            Uuid::new_v4(),
            &fixture.peer,
            session,
            "dev.enzim.Mail",
            "list_emails",
            arguments.clone(),
            None,
            1000,
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "invalid_input");
    assert!(fixture.receiver.try_recv().is_err());
    fixture.authorize(session, &arguments).unwrap();
}

#[tokio::test]
async fn never_replaces_a_non_socket_runtime_path() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("center.sock");
    std::fs::write(&path, b"keep").unwrap();
    assert!(remove_stale_socket(&path).await.is_err());
    assert_eq!(std::fs::read(path).unwrap(), b"keep");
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
async fn wait_pending_returns_the_unchanged_set_when_its_timeout_passes() {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let broker = Broker::new(BrokerConfig {
        socket_path: directory.path().join("center.sock"),
        database_path: directory.path().join("center.db"),
    })
    .unwrap();
    let (_, empty) = pending_reply(
        broker
            .process_control(ControlRequest::WaitPending {
                since: None,
                timeout_ms: 0,
            })
            .await,
    );
    let started = std::time::Instant::now();
    let (requests, version) = pending_reply(
        broker
            .process_control(ControlRequest::WaitPending {
                since: Some(empty),
                timeout_ms: 120,
            })
            .await,
    );
    assert!(requests.is_empty());
    assert_eq!(version, empty);
    assert!(started.elapsed() >= Duration::from_millis(120));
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
                    &[("desktop.open".into(), "new".into())],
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
async fn forget_one_target_preserves_other_live_decisions() {
    let mut contract = sample_registration();
    contract.app.id = "dev.enzim.Settings".into();
    let f = &mut contract.functions[0];
    f.id = "settings.change".into();
    f.risk = crate::protocol::FunctionRisk::Mutating;
    f.allowed_consent = vec![ConsentScope::Once];
    f.required_capabilities = vec!["consent.exact-target".into()];
    let fixture = consent_fixture(contract).await;
    let enabled = json!({"id":"notifications/dnd","value":true});
    let disabled = json!({"id":"notifications/dnd","value":false});
    let session = Uuid::new_v4();
    let once = Uuid::new_v4();
    let pending = Uuid::new_v4();
    fixture.approve(
        fixture.authorize(session, &disabled).unwrap_err(),
        ConsentDecision::Session,
    );
    fixture.approve(
        fixture.authorize(once, &disabled).unwrap_err(),
        ConsentDecision::Once,
    );
    let outstanding = fixture.authorize(pending, &disabled).unwrap_err();
    fixture.approve(
        fixture.authorize(session, &enabled).unwrap_err(),
        ConsentDecision::Always,
    );
    let rules = fixture.broker.state.store.list_permissions().unwrap();
    let key = rules[0].function_id.clone();
    assert!(key.ends_with("notifications/dnd = true"));
    fixture
        .broker
        .process_control(ControlRequest::RevokePermission {
            agent_id: fixture.peer.credential_id.clone(),
            app_id: "dev.enzim.Settings".into(),
            function_id: key,
        })
        .await
        .unwrap();
    fixture.authorize(session, &disabled).unwrap();
    fixture.authorize(once, &disabled).unwrap();
    fixture.approve(outstanding, ConsentDecision::Once);
    assert!(fixture.authorize(session, &enabled).is_err());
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
