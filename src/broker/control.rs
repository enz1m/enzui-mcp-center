use super::*;
use crate::protocol::AppGrant;

impl Broker {
    pub(super) async fn handle_control(
        &self,
        mut stream: UnixStream,
        peer: AuthenticatedPeer,
    ) -> Result<()> {
        let value: Value = tokio::time::timeout(AUTH_TIMEOUT, read_frame(&mut stream)).await??;
        if peer.wire_version == 3
            && value.get("operation").and_then(Value::as_str) == Some("list_commit_reports")
        {
            let request: CommitQuery = serde_json::from_value(value)?;
            let response = json!({"result":self.commit_page(&peer, request)});
            tokio::time::timeout(AUTH_TIMEOUT, write_frame(&mut stream, &response)).await??;
            return Ok(());
        }
        let request: ControlRequest = serde_json::from_value(value)?;
        self.require_active(&peer)
            .map_err(|_| anyhow!("control credential revoked"))?;
        let result = self.process_control(request).await;
        tokio::time::timeout(
            AUTH_TIMEOUT,
            write_frame(&mut stream, &ControlResponse { result }),
        )
        .await??;
        Ok(())
    }

    pub(super) fn commit_page(
        &self,
        peer: &AuthenticatedPeer,
        request: CommitQuery,
    ) -> Result<CommitPage, BrokerError> {
        self.require_active(peer)?;
        if peer.wire_version != 3 || !matches!(peer.role, WireRole::Agent | WireRole::Control) {
            return Err(BrokerError::new(
                "unsupported_operation",
                "Commit report history is unavailable",
            ));
        }
        if !(1..=100).contains(&request.limit)
            || request.cursor.is_some_and(|c| c > i64::MAX as u64)
        {
            return Err(BrokerError::new(
                "invalid_input",
                "Invalid commit report page",
            ));
        }
        self.state
            .commits
            .lock()
            .map_err(|_| {
                BrokerError::new(
                    "storage_unavailable",
                    "Commit report history is unavailable",
                )
            })?
            .prune(std::time::Instant::now());
        let scope = (peer.role == WireRole::Agent).then_some(peer.credential_id.as_str());
        let (reports, next_cursor) = self
            .state
            .store
            .list_commit_reports(scope, request.cursor, request.limit)
            .map_err(|_| {
                BrokerError::new(
                    "storage_unavailable",
                    "Commit report history is unavailable",
                )
            })?;
        Ok(CommitPage {
            kind: PageType::CommitReports,
            reports,
            next_cursor,
        })
    }

    /// Waits for the pending consents to differ from `since`, bounded by the
    /// caller's timeout (at most `MAX_PENDING_WAIT`) and the next consent expiry.
    async fn wait_pending(
        &self,
        since: Option<u64>,
        timeout_ms: u32,
    ) -> Result<ControlPayload, BrokerError> {
        let deadline = tokio::time::Instant::now()
            + Duration::from_millis(u64::from(timeout_ms)).min(MAX_PENDING_WAIT);
        loop {
            // Register before reading, so a change between the read and the wait is not lost.
            let changed = self.state.pending_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let (requests, version, next_expiry) = {
                let policy = self.policy()?;
                let next_expiry = policy
                    .pending
                    .values()
                    .map(|pending| pending.created_unix_ms.saturating_add(CONSENT_TTL_MS))
                    .min();
                (
                    policy.pending.values().cloned().collect(),
                    pending_version(&policy),
                    next_expiry,
                )
            };
            let now = tokio::time::Instant::now();
            if since != Some(version) || now >= deadline {
                return Ok(ControlPayload::PendingVersion { requests, version });
            }
            let mut wake = deadline;
            if let Some(expiry) = next_expiry {
                let remaining = expiry.saturating_sub(now_unix_ms());
                wake = wake.min(now + Duration::from_millis(remaining.saturating_add(1)));
            }
            tokio::select! {
                () = &mut changed => {}
                () = tokio::time::sleep_until(wake) => {}
            }
        }
    }

    pub(super) async fn process_control(
        &self,
        request: ControlRequest,
    ) -> Result<ControlPayload, BrokerError> {
        match request {
            ControlRequest::GetInteractionPolicy => Ok(ControlPayload::InteractionPolicy {
                require_user_review: self
                    .require_user_review
                    .load(std::sync::atomic::Ordering::Relaxed),
            }),
            ControlRequest::SetInteractionPolicy {
                require_user_review,
            } => {
                self.state
                    .store
                    .set_interaction_policy(require_user_review)
                    .map_err(|_| {
                        BrokerError::new("policy_unavailable", "Could not save review policy")
                    })?;
                self.require_user_review
                    .store(require_user_review, std::sync::atomic::Ordering::Relaxed);
                Ok(ControlPayload::InteractionPolicy {
                    require_user_review,
                })
            }
            ControlRequest::ListInstalledApps => {
                self.refresh_installed().await?;
                let live = self.state.apps.read().await;
                let apps = self
                    .installed_apps()
                    .map(|apps| {
                        apps.iter()
                            .map(|(id, app)| crate::protocol::InstalledAppStatus {
                                id: id.clone(),
                                name: app.registration.app.name.clone(),
                                connected: live.contains_key(id),
                                activation_unit: app.unit.clone(),
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(ControlPayload::InstalledApps { apps })
            }
            ControlRequest::RevokeCredential { credential_id } => {
                if !self
                    .state
                    .store
                    .revoke_credential(&credential_id)
                    .map_err(|_| {
                        BrokerError::new("policy_unavailable", "Could not revoke credential")
                    })?
                {
                    return Err(BrokerError::new(
                        "credential_not_found",
                        "No revocable app or agent credential exists",
                    ));
                }
                let revoked_app = self.state.apps.write().await.remove(&credential_id);
                if let Some(app) = revoked_app {
                    let _ = app.disconnect.send(true);
                }
                {
                    let mut policy = self.policy()?;
                    policy.forget(|key| {
                        key.permission.agent_id == credential_id
                            || key.permission.app_id == credential_id
                    });
                    policy.pending.retain(|_, pending| {
                        pending.agent_id != credential_id && pending.app_id != credential_id
                    });
                }
                let mut invocations = self.state.invocations.lock().expect("invocation lock");
                let ids: Vec<_> = invocations
                    .iter()
                    .filter(|(_, pending)| {
                        pending.agent_id == credential_id || pending.app_id == credential_id
                    })
                    .map(|(id, _)| *id)
                    .collect();
                for invocation_id in ids {
                    if let Some(pending) = invocations.remove(&invocation_id) {
                        let _ = pending.app_sender.try_send(BrokerToApp::Cancel {
                            invocation_id: pending.invocation_id,
                            reason: "credential revoked".into(),
                        });
                        let _ = pending
                            .result_sender
                            .send(InvocationEvent::Cancelled { invocation_id });
                    }
                }
                Ok(ControlPayload::CredentialRevoked)
            }
            ControlRequest::ListCredentials => self
                .state
                .store
                .list_credentials()
                .map(|credentials| ControlPayload::Credentials { credentials })
                .map_err(|_| {
                    BrokerError::new("policy_unavailable", "Credential state could not be read")
                }),
            ControlRequest::WaitPending { since, timeout_ms } => {
                self.wait_pending(since, timeout_ms).await
            }
            ControlRequest::ListPending => {
                let policy = self.policy()?;
                Ok(ControlPayload::Pending {
                    requests: policy.pending.values().cloned().collect(),
                })
            }
            ControlRequest::ListPermissions => self
                .state
                .store
                .list_permissions()
                .map(|permissions| ControlPayload::Permissions { permissions })
                .map_err(|_| {
                    BrokerError::new("policy_unavailable", "Permission state could not be read")
                }),
            ControlRequest::RevokePermission {
                agent_id,
                app_id,
                function_id,
            } => {
                if crate::store::grant_from_key(&function_id).is_some() {
                    return self.set_app_grant(&agent_id, &app_id, None);
                }
                let mut policy = self.policy()?;
                self.state
                    .store
                    .revoke_permission(&agent_id, &app_id, &function_id)
                    .map_err(|_| {
                        BrokerError::new(
                            "policy_unavailable",
                            "Permission state could not be updated",
                        )
                    })?;
                let (function, rule) = function_id
                    .split_once('#')
                    .map_or((function_id.as_str(), None), |(name, _)| {
                        (name, Some(function_id.as_str()))
                    });
                let key = PermissionKey {
                    agent_id,
                    app_id,
                    function_id: function.to_owned(),
                };
                let matches = |candidate: Option<&str>| rule.is_none() || rule == candidate;
                let kept = |session: &SessionPermissionKey| {
                    session.permission != key
                        || !matches(
                            session
                                .arguments
                                .as_deref()
                                .and_then(|v| v.split_once('#').map(|(_, target)| target)),
                        )
                };
                policy.once.retain(|session, _| kept(session));
                policy.approved.retain(|session, _| kept(session));
                policy.sessions.retain(|session| {
                    session.permission != key || !matches(session.arguments.as_deref())
                });
                policy.pending.retain(|_, pending| {
                    pending.agent_id != key.agent_id
                        || pending.app_id != key.app_id
                        || pending.function_id != key.function_id
                        || !matches(
                            target::rule(
                                &key.app_id,
                                &key.function_id,
                                pending.arguments_preview.as_deref(),
                            )
                            .as_deref(),
                        )
                });
                drop(policy);
                self.cancel_matching(|pending| {
                    pending.agent_id == key.agent_id
                        && pending.app_id == key.app_id
                        && pending.function_id == key.function_id
                        && matches(pending.target_rule.as_deref())
                });
                Ok(ControlPayload::Revoked)
            }
            ControlRequest::SetAppGrant {
                agent_id,
                app_id,
                grant,
            } => self.set_app_grant(&agent_id, &app_id, grant),
            ControlRequest::ListAudit {
                cursor,
                limit,
                agent_id,
                app_id,
                function_id,
                outcome,
            } => {
                if limit == 0
                    || limit > MAX_AUDIT_PAGE_SIZE
                    || cursor.is_some_and(|value| value > i64::MAX as u64)
                {
                    return Err(BrokerError::new(
                        "invalid_input",
                        "Audit cursor or page limit is invalid",
                    ));
                }
                for value in [&agent_id, &app_id, &function_id].into_iter().flatten() {
                    validate_identifier(value, "audit filter")
                        .map_err(|_| BrokerError::new("invalid_input", "Invalid audit filter"))?;
                }
                self.state
                    .store
                    .list_audit(
                        cursor,
                        limit,
                        agent_id.as_deref(),
                        app_id.as_deref(),
                        function_id.as_deref(),
                        outcome,
                    )
                    .map(|(records, next_cursor)| ControlPayload::Audit {
                        records,
                        next_cursor,
                    })
                    .map_err(|_| {
                        BrokerError::new("policy_unavailable", "Audit history could not be read")
                    })
            }
            ControlRequest::ClearAudit { before_unix_ms } => {
                if before_unix_ms.is_some_and(|value| value > i64::MAX as u64) {
                    return Err(BrokerError::new(
                        "invalid_input",
                        "Audit timestamp is invalid",
                    ));
                }
                self.state
                    .store
                    .clear_audit(before_unix_ms)
                    .map(|deleted| ControlPayload::AuditCleared { deleted })
                    .map_err(|_| {
                        BrokerError::new("policy_unavailable", "Audit history could not be cleared")
                    })
            }
            ControlRequest::Decide {
                request_id,
                decision,
            } => self.decide(request_id, decision),
        }
    }

    fn set_app_grant(
        &self,
        agent_id: &str,
        app_id: &str,
        grant: Option<AppGrant>,
    ) -> Result<ControlPayload, BrokerError> {
        let unavailable = |_| {
            BrokerError::new(
                "policy_unavailable",
                "Permission state could not be updated",
            )
        };
        if let Some(grant) = grant {
            let enrolled = |id, role| {
                self.state
                    .store
                    .credential(id, role)
                    .map(|credential| credential.is_some())
                    .map_err(unavailable)
            };
            if !enrolled(agent_id, WireRole::Agent)? || !enrolled(app_id, WireRole::App)? {
                return Err(BrokerError::new(
                    "credential_not_found",
                    "The agent or app is not enrolled",
                ));
            }
            if !grants::available(app_id).contains(&grant) {
                return Err(BrokerError::new(
                    "consent_scope_forbidden",
                    "This app does not offer that grant",
                ));
            }
        }
        let mut policy = self.policy()?;
        let previous = self
            .state
            .store
            .app_grant(agent_id, app_id, "")
            .map_err(unavailable)?
            .map(|(grant, _)| grant);
        self.state
            .store
            .set_app_grant(agent_id, app_id, grant)
            .map_err(unavailable)?;
        if let Some(grant) = grant.filter(|grant| Some(*grant) >= previous) {
            policy.pending.retain(|_, pending| {
                pending.agent_id != agent_id
                    || pending.app_id != app_id
                    || !pending.app_grants.contains(&grant)
            });
            return Ok(ControlPayload::Decided);
        }
        let matches = |key: &PermissionKey| key.agent_id == agent_id && key.app_id == app_id;
        policy.forget(|key| matches(&key.permission));
        policy
            .pending
            .retain(|_, pending| pending.agent_id != agent_id || pending.app_id != app_id);
        drop(policy);
        self.cancel_matching(|pending| pending.agent_id == agent_id && pending.app_id == app_id);
        Ok(ControlPayload::Revoked)
    }

    fn grant_once(
        policy: &mut EphemeralPolicy,
        pending: &PendingConsent,
        permission: PermissionKey,
        rule: Option<&str>,
    ) -> Result<(), BrokerError> {
        if policy.once.len() >= MAX_EPHEMERAL_GRANTS {
            return Err(BrokerError::new("broker_busy", "Too many one-shot grants"));
        }
        *policy
            .once
            .entry(SessionPermissionKey {
                permission,
                session_id: pending.session_id,
                arguments: Some(target::once_key(
                    pending.arguments_sha256.as_deref().unwrap_or_default(),
                    rule,
                )),
            })
            .or_default() += 1;
        Ok(())
    }

    pub(super) fn decide(
        &self,
        request_id: Uuid,
        decision: ConsentDecision,
    ) -> Result<ControlPayload, BrokerError> {
        let mut policy = self.policy()?;
        let pending = policy.pending.get(&request_id).cloned().ok_or_else(|| {
            BrokerError::new("request_not_found", "The pending request no longer exists")
        })?;
        let key = PermissionKey {
            agent_id: pending.agent_id.clone(),
            app_id: pending.app_id.clone(),
            function_id: pending.function_id.clone(),
        };
        let rule = target::rule(
            &key.app_id,
            &key.function_id,
            pending.arguments_preview.as_deref(),
        );
        let cancel_key = (decision == ConsentDecision::Never).then(|| key.clone());
        // Bind before granting, so a full table never leaves a grant unbound.
        if !matches!(decision, ConsentDecision::Never | ConsentDecision::Deny) {
            Self::bind_subject(
                &mut policy,
                &pending,
                key.clone(),
                rule.as_deref(),
                decision,
            )?;
        }
        match decision {
            ConsentDecision::Once => {
                require_scope(&pending, ConsentScope::Once)?;
                Self::grant_once(&mut policy, &pending, key, rule.as_deref())?;
            }
            ConsentDecision::Session => {
                require_scope(&pending, ConsentScope::Session)?;
                if policy.sessions.len() >= MAX_EPHEMERAL_GRANTS {
                    return Err(BrokerError::new("broker_busy", "Too many session grants"));
                }
                policy.sessions.insert(SessionPermissionKey {
                    permission: key,
                    session_id: pending.session_id,
                    arguments: rule.or_else(|| {
                        (pending.risk == crate::protocol::FunctionRisk::Destructive)
                            .then(|| pending.arguments_sha256.unwrap_or_default())
                    }),
                });
            }
            ConsentDecision::Always => {
                require_scope(&pending, ConsentScope::Always)?;
                self.state
                    .store
                    .set_permission(
                        &pending.agent_id,
                        &pending.app_id,
                        rule.as_deref().unwrap_or(&pending.function_id),
                        true,
                    )
                    .map_err(|_| {
                        BrokerError::new(
                            "policy_unavailable",
                            "Permission state could not be updated",
                        )
                    })?;
            }
            ConsentDecision::AppLook
            | ConsentDecision::AppChange
            | ConsentDecision::AppEverything => {
                let grant = match decision {
                    ConsentDecision::AppLook => AppGrant::Look,
                    ConsentDecision::AppChange => AppGrant::Change,
                    _ => AppGrant::Everything,
                };
                if !pending.app_grants.contains(&grant) {
                    return Err(BrokerError::new(
                        "consent_scope_forbidden",
                        "This request does not offer that grant",
                    ));
                }
                self.state
                    .store
                    .set_app_grant(&pending.agent_id, &pending.app_id, Some(grant))
                    .map_err(|_| {
                        BrokerError::new(
                            "policy_unavailable",
                            "Permission state could not be updated",
                        )
                    })?;
                policy.pending.retain(|_, other| {
                    other.agent_id != key.agent_id
                        || other.app_id != key.app_id
                        || !other.app_grants.contains(&grant)
                });
                // An unreviewed send may still ask once; this answer covers the call shown.
                if pending.risk == crate::protocol::FunctionRisk::ExternalSideEffect
                    && pending.allowed_consent.contains(&ConsentScope::Once)
                {
                    Self::grant_once(&mut policy, &pending, key, rule.as_deref())?;
                }
            }
            ConsentDecision::Never => {
                self.state
                    .store
                    .set_permission(
                        &pending.agent_id,
                        &pending.app_id,
                        &pending.function_id,
                        false,
                    )
                    .map_err(|_| {
                        BrokerError::new(
                            "policy_unavailable",
                            "Permission state could not be updated",
                        )
                    })?;
                policy.forget(|session| session.permission == key);
                policy.pending.retain(|_, other| {
                    other.agent_id != key.agent_id
                        || other.app_id != key.app_id
                        || other.function_id != key.function_id
                });
            }
            ConsentDecision::Deny => {
                if policy.declined.len() >= MAX_EPHEMERAL_GRANTS {
                    let now = now_unix_ms();
                    policy.declined.retain(|_, until| *until > now);
                }
                if policy.declined.len() < MAX_EPHEMERAL_GRANTS {
                    policy.declined.insert(
                        SessionPermissionKey {
                            permission: key,
                            session_id: pending.session_id,
                            arguments: Some(target::once_key(
                                pending.arguments_sha256.as_deref().unwrap_or_default(),
                                rule.as_deref(),
                            )),
                        },
                        now_unix_ms().saturating_add(DECLINE_COOLDOWN_MS),
                    );
                }
            }
        }
        policy.pending.remove(&request_id);
        drop(policy);
        if let Some(key) = cancel_key {
            self.cancel_matching(|pending| {
                pending.agent_id == key.agent_id
                    && pending.app_id == key.app_id
                    && pending.function_id == key.function_id
            });
        }
        Ok(ControlPayload::Decided)
    }
}
