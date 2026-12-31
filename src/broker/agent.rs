use super::*;

impl Broker {
    pub(super) async fn handle_agent(
        &self,
        mut stream: UnixStream,
        peer: AuthenticatedPeer,
    ) -> Result<()> {
        let value: Value = tokio::time::timeout(AUTH_TIMEOUT, read_frame(&mut stream)).await??;
        if peer.wire_version == 3
            && value
                .get("operation")
                .and_then(|op| op.get("operation"))
                .and_then(Value::as_str)
                == Some("list_commit_reports")
        {
            let request: AgentCommitQuery = serde_json::from_value(value)?;
            let result = self.commit_page(&peer, request.operation);
            let response = json!({"request_id":request.request_id,"result":result});
            tokio::time::timeout(AUTH_TIMEOUT, write_frame(&mut stream, &response)).await??;
            return Ok(());
        }
        // Legacy schemas still reject every extension and every unknown field.
        let request: AgentRequest = serde_json::from_value(value)?;
        let request_id = request.request_id;
        let result = tokio::select! {
            result = self.process_agent_request(&peer, request) => result,
            _ = stream.read_u8() => return Ok(()),
        };
        tokio::time::timeout(
            AUTH_TIMEOUT,
            write_frame(&mut stream, &AgentResponse { request_id, result }),
        )
        .await??;
        Ok(())
    }

    pub(super) async fn process_agent_request(
        &self,
        peer: &AuthenticatedPeer,
        request: AgentRequest,
    ) -> Result<AgentPayload, BrokerError> {
        self.require_active(peer)?;
        validate_operation(&request.operation)?;
        // Ending a session or cancelling a call only releases state; a catalog
        // failure must not keep the caller's grants or calls alive.
        if !matches!(
            request.operation,
            AgentOperation::EndSession | AgentOperation::CancelInvocation { .. }
        ) {
            self.refresh_installed().await?;
        }
        let request_id = request.request_id;
        match request.operation {
            AgentOperation::EndSession => {
                {
                    let mut policy = self.policy()?;
                    policy.forget(|key| {
                        key.permission.agent_id == peer.credential_id
                            && key.session_id == request.session_id
                    });
                    policy.pending.retain(|_, pending| {
                        pending.agent_id != peer.credential_id
                            || pending.session_id != request.session_id
                    });
                }
                self.cancel_matching(|pending| {
                    pending.agent_id == peer.credential_id
                        && pending.session_id == request.session_id
                });
                Ok(AgentPayload::SessionEnded)
            }
            AgentOperation::ListApps {
                query,
                cursor,
                limit,
            } => {
                self.list_apps(query.as_deref(), cursor.as_deref(), limit)
                    .await
            }
            AgentOperation::ListFunctions {
                app_id,
                query,
                cursor,
                limit,
            } => {
                self.list_functions(&app_id, query.as_deref(), cursor.as_deref(), limit)
                    .await
            }
            AgentOperation::InspectFunction {
                app_id,
                function_id,
            } => self.inspect_function(&app_id, &function_id).await,
            AgentOperation::Invoke {
                app_id,
                function_id,
                arguments,
                idempotency_key,
                timeout_ms,
                expected_manifest,
                require_once,
            } => {
                if let Some(expected) = &expected_manifest {
                    let apps = self.catalog_apps().await;
                    let app = apps.get(&app_id).ok_or_else(manifest_changed)?;
                    if manifest_digest(app) != *expected {
                        return Err(manifest_changed());
                    }
                }
                self.invoke(
                    request_id,
                    peer,
                    request.session_id,
                    &app_id,
                    &function_id,
                    arguments,
                    idempotency_key,
                    timeout_ms,
                    expected_manifest.as_deref(),
                    require_once,
                )
                .await
            }
            AgentOperation::CancelInvocation { invocation_id } => {
                self.cancel_invocation(peer, request.session_id, invocation_id)
            }
        }
    }

    pub(super) async fn list_apps(
        &self,
        query: Option<&str>,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<AgentPayload, BrokerError> {
        let apps = self.catalog_apps().await;
        let installed = self.installed_apps();
        let query = query.unwrap_or_default().to_lowercase();
        let mut matches = apps
            .values()
            .filter(|app| cursor.is_none_or(|cursor| app.registration.app.id.as_str() > cursor))
            .filter(|app| {
                query.is_empty()
                    || app.registration.app.id.to_lowercase().contains(&query)
                    || app.registration.app.name.to_lowercase().contains(&query)
                    || app
                        .registration
                        .app
                        .description
                        .to_lowercase()
                        .contains(&query)
            })
            .map(|app| AppSummary {
                id: app.registration.app.id.clone(),
                name: app.registration.app.name.clone(),
                description: app.registration.app.description.clone(),
                function_count: app.registration.functions.len(),
                installed: installed
                    .as_ref()
                    .is_some_and(|apps| apps.get(&app.registration.app.id).is_some()),
                running: !app.connection_id.is_nil(),
            })
            .collect::<Vec<_>>();
        let limit = normalized_limit(limit);
        let next_cursor = (matches.len() > limit).then(|| matches[limit - 1].id.clone());
        matches.truncate(limit);
        Ok(AgentPayload::Apps {
            apps: matches,
            next_cursor,
        })
    }

    pub(super) async fn list_functions(
        &self,
        app_id: &str,
        query: Option<&str>,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<AgentPayload, BrokerError> {
        let apps = self.catalog_apps().await;
        let app = apps.get(app_id).ok_or_else(|| {
            BrokerError::new("app_unavailable", "The requested app is not running")
        })?;
        let query = query.unwrap_or_default().to_lowercase();
        let mut functions = app
            .registration
            .functions
            .iter()
            .filter(|function| cursor.is_none_or(|cursor| function.id.as_str() > cursor))
            .filter(|function| {
                query.is_empty()
                    || function.id.to_lowercase().contains(&query)
                    || function.title.to_lowercase().contains(&query)
                    || function.description.to_lowercase().contains(&query)
            })
            .map(|function| FunctionSummary {
                id: function.id.clone(),
                title: function.title.clone(),
                description: function.description.clone(),
                risk: function.risk,
            })
            .collect::<Vec<_>>();
        functions.sort_by(|left, right| left.id.cmp(&right.id));
        let limit = normalized_limit(limit);
        let next_cursor = (functions.len() > limit).then(|| functions[limit - 1].id.clone());
        functions.truncate(limit);
        Ok(AgentPayload::Functions {
            app_id: app_id.to_owned(),
            functions,
            next_cursor,
        })
    }

    pub(super) async fn inspect_function(
        &self,
        app_id: &str,
        function_id: &str,
    ) -> Result<AgentPayload, BrokerError> {
        let apps = self.catalog_apps().await;
        let app = apps.get(app_id).ok_or_else(|| {
            BrokerError::new("app_unavailable", "The requested app is not running")
        })?;
        let function = function(app, function_id)?.clone();
        Ok(AgentPayload::Function {
            app_id: app_id.to_owned(),
            function,
            manifest: manifest_digest(app),
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keeps the complete credential, session and function binding explicit at the authorization boundary."
    )]
    pub(super) async fn invoke(
        &self,
        invocation_id: Uuid,
        peer: &AuthenticatedPeer,
        session_id: Uuid,
        app_id: &str,
        function_id: &str,
        arguments: Value,
        idempotency_key: Option<String>,
        timeout_ms: u64,
        expected_manifest: Option<&str>,
        require_once: bool,
    ) -> Result<AgentPayload, BrokerError> {
        if !(1..=120_000).contains(&timeout_ms)
            || idempotency_key
                .as_ref()
                .is_some_and(|key| key.is_empty() || key.len() > 128)
        {
            return Err(BrokerError::new(
                "invalid_input",
                "Invalid timeout or idempotency key",
            ));
        }
        self.check_rate_limit(&peer.credential_id)?;
        let started = tokio::time::Instant::now();
        self.ensure_available(
            invocation_id,
            peer,
            session_id,
            app_id,
            function_id,
            &arguments,
            timeout_ms,
            require_once,
            expected_manifest,
        )
        .await?;
        let described = self
            .describe(
                invocation_id,
                peer,
                session_id,
                app_id,
                function_id,
                &arguments,
                require_once,
                expected_manifest,
                started + Duration::from_millis(timeout_ms).min(subject::PROMPT_LIMIT),
            )
            .await?;
        let timeout_ms = timeout_ms.saturating_sub(started.elapsed().as_millis() as u64);
        if timeout_ms == 0 {
            return Err(BrokerError::new(
                "timeout",
                "App activation used the call deadline",
            ));
        }
        // Pin the registration so disconnect cannot race authorization and recreate cleared grants.
        let apps = self.state.apps.read().await;
        let app = apps.get(app_id).cloned().ok_or_else(|| {
            BrokerError::new("app_unavailable", "The requested app is not running")
        })?;
        if expected_manifest.is_some_and(|expected| manifest_digest(&app) != expected) {
            return Err(manifest_changed());
        }
        // Another process of the app may no longer mean the same item.
        let described = described.filter(|described| described.connection_id == app.connection_id);
        let descriptor = function(&app, function_id)?;
        self.review_policy(descriptor)?;
        let (input_validator, output_validator) = &app.validators[function_id];
        if let Err(error) = validate_compiled(input_validator, &arguments, "arguments") {
            self.state.store.audit(
                invocation_id,
                &peer.credential_id,
                app_id,
                function_id,
                AuditOutcome::InvalidArguments,
            );
            return Err(error);
        }
        let timeout = Duration::from_millis(timeout_ms.max(1)).min(MAX_CALL_TIMEOUT);
        let app_invocation_id = Uuid::new_v4();
        let digest = arguments_digest(&arguments);
        let preview = arguments_preview(&arguments);
        let target_rule = target::rule(app_id, function_id, preview.as_deref());
        let approval_key = SessionPermissionKey {
            permission: PermissionKey {
                agent_id: peer.credential_id.clone(),
                app_id: app_id.to_owned(),
                function_id: function_id.to_owned(),
            },
            session_id,
            arguments: Some(target::once_key(&digest, target_rule.as_deref())),
        };
        let mut invocation = Invocation {
            invocation_id: app_invocation_id,
            function_id: function_id.to_owned(),
            arguments,
            caller: AgentCaller {
                credential_id: peer.credential_id.clone(),
                display_name: peer.display_name.clone(),
                session_id,
            },
            deadline_unix_ms: now_unix_ms()
                .saturating_add(timeout.as_millis().try_into().unwrap_or(u64::MAX)),
            idempotency_key,
            // Reserves room in the size check; replaced once consent is consumed.
            approved_subject: Some("0".repeat(128)),
        };
        // Check the larger app frame before consuming consent.
        if serde_json::to_vec(&json!({"type": "invoke", "invocation": &invocation}))
            .is_ok_and(|bytes| bytes.len() > MAX_FRAME_BYTES)
        {
            return Err(BrokerError::new(
                "invalid_input",
                "The arguments are too large to deliver to the app",
            ));
        }
        // Reserve queue capacity before consuming a single-use permission.
        let permit = app.sender.try_reserve().map_err(|_| {
            BrokerError::new(
                "app_unavailable",
                "The app is disconnected or its invocation queue is full",
            )
        })?;
        let (result_sender, result_receiver) = oneshot::channel();
        {
            let mut invocations = self.state.invocations.lock().expect("invocation lock");
            if invocations.contains_key(&invocation_id) {
                return Err(BrokerError::new(
                    "duplicate_request",
                    "The request ID is already in use",
                ));
            }
            if invocations.len() >= MAX_CONCURRENT_INVOCATIONS {
                return Err(BrokerError::new(
                    "broker_busy",
                    "The broker has reached its concurrent invocation limit",
                ));
            }
            let mut commits = CommitLedger::tracks(app.wire_version, descriptor.risk)
                .then(|| self.state.commits.lock().expect("commit ledger lock"));
            if commits.as_mut().is_some_and(|ledger| {
                !ledger.can_admit(app_invocation_id, std::time::Instant::now())
            }) {
                return Err(BrokerError::new(
                    "broker_busy",
                    "Commit report retention is full; retry later",
                ));
            }
            self.require_active(peer)?;
            let mut policy = self.policy()?;
            self.authorize_with(
                &mut policy,
                invocation_id,
                peer,
                session_id,
                &app,
                descriptor,
                &digest,
                preview,
                true,
                require_once,
                described.as_ref(),
            )?;
            invocation.approved_subject = policy.approved_subject(&approval_key);
            drop(policy);
            if let Some(ledger) = commits.as_mut() {
                ledger
                    .admit(
                        CommitIdentity {
                            invocation_id: app_invocation_id,
                            request_id: invocation_id,
                            agent_id: peer.credential_id.clone(),
                            app_id: app_id.to_owned(),
                            function_id: function_id.to_owned(),
                            session_id,
                        },
                        app.connection_id,
                        std::time::Instant::now(),
                    )
                    .map_err(|_| {
                        BrokerError::new("broker_busy", "Commit report identity unavailable")
                    })?;
            }
            // Cancel must never reach an app before the Invoke it cancels.
            self.state.store.audit(
                invocation_id,
                &peer.credential_id,
                app_id,
                function_id,
                AuditOutcome::Dispatched,
            );
            invocations.insert(
                invocation_id,
                PendingInvocation {
                    target_rule,
                    invocation_id: app_invocation_id,
                    app_id: app_id.to_owned(),
                    function_id: function_id.to_owned(),
                    connection_id: app.connection_id,
                    agent_id: peer.credential_id.clone(),
                    session_id,
                    app_sender: app.sender.clone(),
                    result_sender,
                },
            );
            permit.send(BrokerToApp::Invoke { invocation });
        }
        drop(apps);
        let _guard = InvocationGuard {
            state: Arc::clone(&self.state),
            id: invocation_id,
            app_invocation_id,
        };

        let event = match tokio::time::timeout(timeout, result_receiver).await {
            Ok(Ok(event)) => event,
            Ok(Err(_)) => {
                self.state.store.audit(
                    invocation_id,
                    &peer.credential_id,
                    app_id,
                    function_id,
                    AuditOutcome::AppDisconnected,
                );
                self.state
                    .end_commit(app_invocation_id, AuditOutcome::AppDisconnected);
                return Err(BrokerError::new(
                    "app_unavailable",
                    "The app disconnected before returning a result",
                ));
            }
            Err(_) => {
                {
                    let mut invocations = self.state.invocations.lock().expect("invocation lock");
                    if invocations
                        .get(&invocation_id)
                        .is_some_and(|pending| pending.invocation_id == app_invocation_id)
                    {
                        invocations.remove(&invocation_id);
                    }
                }
                let _ = app.sender.try_send(BrokerToApp::Cancel {
                    invocation_id: app_invocation_id,
                    reason: "deadline exceeded".to_owned(),
                });
                self.state.store.audit(
                    invocation_id,
                    &peer.credential_id,
                    app_id,
                    function_id,
                    AuditOutcome::Timeout,
                );
                self.state
                    .end_commit(app_invocation_id, AuditOutcome::Timeout);
                return Err(BrokerError::new(
                    "deadline_exceeded",
                    "The app did not complete the call before its deadline",
                ));
            }
        };

        match event {
            InvocationEvent::Completed { result, .. } => {
                let result_bytes = serde_json::to_vec(&result).map_err(|_| {
                    BrokerError::new("invalid_app_result", "The app returned invalid JSON")
                })?;
                if result_bytes.len() > descriptor.max_result_bytes as usize {
                    self.state.store.audit(
                        invocation_id,
                        &peer.credential_id,
                        app_id,
                        function_id,
                        AuditOutcome::ResultTooLarge,
                    );
                    self.state
                        .end_commit(app_invocation_id, AuditOutcome::ResultTooLarge);
                    return Err(BrokerError::new(
                        "result_too_large",
                        "The app result exceeded its declared limit; use pagination",
                    ));
                }
                self.require_active(peer)?;
                if let Err(error) = validate_compiled(output_validator, &result, "app result") {
                    self.state.store.audit(
                        invocation_id,
                        &peer.credential_id,
                        app_id,
                        function_id,
                        AuditOutcome::InvalidAppResult,
                    );
                    self.state
                        .end_commit(app_invocation_id, AuditOutcome::InvalidAppResult);
                    return Err(error);
                }
                self.state.store.audit(
                    invocation_id,
                    &peer.credential_id,
                    app_id,
                    function_id,
                    AuditOutcome::Completed,
                );
                self.state
                    .end_commit(app_invocation_id, AuditOutcome::Completed);
                Ok(AgentPayload::Invocation {
                    app_id: app_id.to_owned(),
                    function_id: function_id.to_owned(),
                    result,
                })
            }
            InvocationEvent::Failed { code, message, .. } => {
                self.state.store.audit(
                    invocation_id,
                    &peer.credential_id,
                    app_id,
                    function_id,
                    AuditOutcome::AppError,
                );
                self.state
                    .end_commit(app_invocation_id, AuditOutcome::AppError);
                if code == subject::TARGET_CHANGED {
                    self.forget_changed_subject(&approval_key, &digest);
                }
                Err(BrokerError::new(
                    safe_code(&code),
                    bounded_message(&message),
                ))
            }
            InvocationEvent::Cancelled { .. } => {
                self.state.store.audit(
                    invocation_id,
                    &peer.credential_id,
                    app_id,
                    function_id,
                    AuditOutcome::Cancelled,
                );
                self.state
                    .end_commit(app_invocation_id, AuditOutcome::Cancelled);
                Err(BrokerError::new(
                    "cancelled",
                    "The invocation was cancelled",
                ))
            }
            InvocationEvent::Accepted { .. } | InvocationEvent::Progress { .. } => {
                Err(BrokerError::new(
                    "invalid_app_result",
                    "The app returned a non-terminal event",
                ))
            }
        }
    }

    pub(super) fn cancel_invocation(
        &self,
        peer: &AuthenticatedPeer,
        session_id: Uuid,
        invocation_id: Uuid,
    ) -> Result<AgentPayload, BrokerError> {
        let pending = {
            let mut invocations = self.state.invocations.lock().map_err(|_| {
                BrokerError::new("broker_unavailable", "Invocation state is unavailable")
            })?;
            if !invocations.get(&invocation_id).is_some_and(|pending| {
                pending.agent_id == peer.credential_id && pending.session_id == session_id
            }) {
                return Err(BrokerError::new(
                    "invocation_not_found",
                    "No invocation belongs to this caller",
                ));
            }
            invocations.remove(&invocation_id)
        };
        if let Some(pending) = pending {
            self.state
                .end_commit(pending.invocation_id, AuditOutcome::Cancelled);
            let _ = pending.app_sender.try_send(BrokerToApp::Cancel {
                invocation_id: pending.invocation_id,
                reason: "MCP request cancelled".to_owned(),
            });
            let _ = pending
                .result_sender
                .send(InvocationEvent::Cancelled { invocation_id });
        }
        Ok(AgentPayload::Cancelled { invocation_id })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keeps the complete credential, session and function binding explicit at the authorization boundary."
    )]
    pub(super) fn authorize(
        &self,
        request_id: Uuid,
        peer: &AuthenticatedPeer,
        session_id: Uuid,
        app: &RegisteredApp,
        function: &FunctionDescriptor,
        digest: &str,
        preview: Option<String>,
        consume_once: bool,
        require_once: bool,
        described: Option<&subject::Described>,
    ) -> Result<(), BrokerError> {
        self.require_active(peer)?;
        self.authorize_with(
            &mut *self.policy()?,
            request_id,
            peer,
            session_id,
            app,
            function,
            digest,
            preview,
            consume_once,
            require_once,
            described,
        )
    }

    /// Decides under the caller's policy lock, so the grant a call uses and the
    /// item it was given for are read together.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keeps the complete credential, session and function binding explicit at the authorization boundary."
    )]
    fn authorize_with(
        &self,
        policy: &mut EphemeralPolicy,
        request_id: Uuid,
        peer: &AuthenticatedPeer,
        session_id: Uuid,
        app: &RegisteredApp,
        function: &FunctionDescriptor,
        digest: &str,
        preview: Option<String>,
        consume_once: bool,
        require_once: bool,
        described: Option<&subject::Described>,
    ) -> Result<(), BrokerError> {
        if self
            .state
            .store
            .installed_app_enabled(&app.registration.app.id)
            .ok()
            .flatten()
            == Some(false)
        {
            return Err(BrokerError::new(
                "app_unavailable",
                "Installed app was removed",
            ));
        }
        if !self
            .state
            .store
            .credential(&app.registration.app.id, WireRole::App)
            .ok()
            .flatten()
            .is_some_and(|credential| {
                <[u8; 32]>::from(Sha256::digest(&credential.secret)) == app.secret_digest
            })
        {
            return Err(BrokerError::new(
                "app_unavailable",
                "The app credential is no longer active",
            ));
        }
        let key = PermissionKey {
            agent_id: peer.credential_id.clone(),
            app_id: app.registration.app.id.clone(),
            function_id: function.id.clone(),
        };
        let remembered =
            self.state
                .store
                .persistent_permission(&key.agent_id, &key.app_id, &key.function_id);
        let required = grants::required(&key.app_id, function);
        let grant = self
            .state
            .store
            .app_grant(&key.agent_id, &key.app_id, &key.function_id)
            .map_err(|_| {
                BrokerError::new("policy_unavailable", "Permission state could not be read")
            })?;
        let mut app_grants = grants::offered(&key.app_id, required, grant.map(|(grant, _)| grant));
        let mut new_function = false;
        if matches!(remembered, Ok(None | Some(true)))
            && let (Some(required), Some((grant, excepted))) = (required, grant)
            && grant >= required
        {
            new_function = excepted && grant != crate::protocol::AppGrant::Everything;
            if require_once && grants::sends_unreviewed(function) {
                app_grants.clear();
            } else if !new_function {
                return Ok(());
            }
        }
        let specific = target::specific(&key.app_id, &key.function_id);
        let rule = target::rule(&key.app_id, &key.function_id, preview.as_deref());
        let target_capable = function
            .required_capabilities
            .iter()
            .any(|c| c == "consent.exact-target")
            && matches!(
                function.risk,
                crate::protocol::FunctionRisk::Mutating
                    | crate::protocol::FunctionRisk::SensitiveRead
            )
            && function.allowed_consent.contains(&ConsentScope::Once);
        let allowed = if require_once || (specific && rule.is_none()) {
            if !function.allowed_consent.contains(&ConsentScope::Once) {
                return Err(BrokerError::new(
                    "permission_denied",
                    "The app cannot offer one-time consent",
                ));
            }
            vec![ConsentScope::Once]
        } else if specific && target_capable {
            vec![
                ConsentScope::Once,
                ConsentScope::Session,
                ConsentScope::Always,
            ]
        } else {
            function.allowed_consent.clone()
        };
        match remembered {
            Ok(Some(true)) if !specific && allowed.contains(&ConsentScope::Always) => {
                return Ok(());
            }
            Ok(Some(true)) => {}
            Ok(Some(false)) => {
                self.state.store.audit(
                    request_id,
                    &peer.credential_id,
                    &app.registration.app.id,
                    &function.id,
                    AuditOutcome::PermissionDenied,
                );
                return Err(BrokerError::new(
                    "permission_denied",
                    "The user has denied this function for this agent",
                ));
            }
            Ok(None) => {}
            Err(_) => {
                return Err(BrokerError::new(
                    "policy_unavailable",
                    "Permission state could not be read",
                ));
            }
        }

        if peer.credential_id == "dev.enzim.Assistant"
            && key.app_id == "dev.enzim.Settings"
            && function.risk == crate::protocol::FunctionRisk::ReadOnly
            && matches!(
                function.id.as_str(),
                "settings.search" | "settings.read" | "desktop.status" | "desktop.downloads"
            )
        {
            return Ok(());
        }

        if allowed.contains(&ConsentScope::Always)
            && let Some(id) = &rule
        {
            match self
                .state
                .store
                .persistent_permission(&key.agent_id, &key.app_id, id)
            {
                Ok(Some(true)) => return Ok(()),
                Ok(Some(false)) => {
                    return Err(BrokerError::new(
                        "permission_denied",
                        "This target was denied",
                    ));
                }
                Ok(None) => (),
                Err(_) => {
                    return Err(BrokerError::new(
                        "policy_unavailable",
                        "Permission state could not be read",
                    ));
                }
            }
        }
        let session_key = SessionPermissionKey {
            permission: key,
            session_id,
            arguments: rule.clone().or_else(|| {
                (function.risk == crate::protocol::FunctionRisk::Destructive)
                    .then(|| digest.to_owned())
            }),
        };
        if allowed.contains(&ConsentScope::Session) && policy.sessions.contains(&session_key) {
            return Ok(());
        }
        let once_key = SessionPermissionKey {
            arguments: Some(target::once_key(digest, rule.as_deref())),
            ..session_key
        };
        if function.allowed_consent.contains(&ConsentScope::Once)
            && let Some(remaining) = policy.once.get_mut(&once_key)
        {
            if consume_once {
                *remaining = remaining.saturating_sub(1);
            }
            if *remaining == 0 {
                policy.once.remove(&once_key);
            }
            return Ok(());
        }

        let now = now_unix_ms();
        policy.declined.retain(|_, until| *until > now);
        if policy.declined.contains_key(&once_key) {
            self.state.store.audit(
                request_id,
                &peer.credential_id,
                &app.registration.app.id,
                &function.id,
                AuditOutcome::PermissionDenied,
            );
            return Err(BrokerError::new(
                "permission_denied",
                "The user declined this request; ask again later or with other arguments",
            ));
        }

        // A consent decision must cover the exact arguments shown to the user.
        // A new request replaces an earlier one for the function, once it can be shown.
        let replaced = |pending: &PendingConsent| {
            pending.agent_id == peer.credential_id
                && pending.session_id == session_id
                && pending.app_id == app.registration.app.id
                && pending.function_id == function.id
        };
        let existing = policy
            .pending
            .values()
            .find(|pending| {
                replaced(pending)
                    && pending.arguments_sha256.as_deref() == Some(digest)
                    && pending.allowed_consent == allowed
                    && pending.app_grants == app_grants
            })
            .map(|pending| pending.request_id);
        let request_id = existing.unwrap_or_else(Uuid::new_v4);
        if existing.is_none() {
            let others = || policy.pending.values().filter(|pending| !replaced(pending));
            if others().count() >= MAX_PENDING_CONSENT {
                return Err(BrokerError::new(
                    "broker_busy",
                    "Too many pending consent requests",
                ));
            }
            if preview
                .as_ref()
                .is_some_and(|p| p.len() > ARGUMENTS_PREVIEW_LIMIT)
            {
                return Err(BrokerError::new(
                    "invalid_arguments",
                    "The complete change is too large to review. Split it into smaller changes.",
                ));
            }
            let subject = match described {
                Some(described) => described.clone(),
                None if subject::describes(function) => {
                    return Err(BrokerError::new(
                        subject::SUBJECT_REQUIRED,
                        "The permission changed during the call. Try again.",
                    ));
                }
                None => subject::Described {
                    unknown: function.risk == crate::protocol::FunctionRisk::Destructive,
                    ..Default::default()
                },
            };
            let request = PendingConsent {
                request_id,
                agent_id: peer.credential_id.clone(),
                agent_name: peer.display_name.clone(),
                session_id,
                app_id: app.registration.app.id.clone(),
                app_name: app.enrolled_name.clone(),
                function_id: function.id.clone(),
                function_title: function.title.clone(),
                function_description: function.description.clone(),
                risk: function.risk,
                allowed_consent: allowed.clone(),
                created_unix_ms: now_unix_ms(),
                arguments_sha256: Some(digest.to_owned()),
                arguments_preview: preview,
                app_grants,
                new_function,
                subject: subject.rows,
                subject_complete: subject.complete,
                subject_unknown: subject.unknown,
                subject_version: subject.version,
            };
            let batch = others()
                .chain(std::iter::once(&request))
                .collect::<Vec<_>>();
            if serde_json::to_vec(&batch).map_or(true, |bytes| bytes.len() > MAX_FRAME_BYTES - 1024)
            {
                return Err(BrokerError::new(
                    "broker_busy",
                    "Finish a pending review before requesting another.",
                ));
            }
            policy.pending.retain(|_, pending| !replaced(pending));
            policy.pending.insert(request_id, request);
        }
        self.state.store.audit(
            request_id,
            &peer.credential_id,
            &app.registration.app.id,
            &function.id,
            AuditOutcome::PermissionRequired,
        );
        Err(BrokerError::new(
            "permission_required",
            "User approval is required. Approve the pending request, then retry the call.",
        )
        .detail("request_id", request_id.to_string())
        .detail("risk", json!(function.risk))
        .detail("allowed_consent", json!(allowed)))
    }

    pub(super) fn check_rate_limit(&self, agent_id: &str) -> Result<(), BrokerError> {
        const WINDOW_MS: u64 = 60_000;
        const MAX_INVOCATIONS_PER_WINDOW: usize = 200;

        let now = now_unix_ms();
        let mut policy = self.policy()?;
        let times = policy
            .invocation_times
            .entry(agent_id.to_owned())
            .or_default();
        while times
            .front()
            .is_some_and(|time| now.saturating_sub(*time) >= WINDOW_MS)
        {
            times.pop_front();
        }
        if times.len() >= MAX_INVOCATIONS_PER_WINDOW {
            return Err(BrokerError::new(
                "rate_limited",
                "This agent has reached the invocation rate limit; retry later",
            ));
        }
        times.push_back(now);
        Ok(())
    }
}

pub(super) fn manifest_digest(app: &RegisteredApp) -> String {
    arguments_digest(&json!(app.registration.as_ref()))
}

pub(super) fn manifest_changed() -> BrokerError {
    BrokerError::new(
        "manifest_changed",
        "The app's function catalog changed. Inspect it again.",
    )
}
