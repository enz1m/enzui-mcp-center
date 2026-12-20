use super::*;

impl Broker {
    pub(super) async fn handle_app(
        &self,
        stream: UnixStream,
        peer: AuthenticatedPeer,
    ) -> Result<()> {
        let connection_id = Uuid::new_v4();
        let (mut reader, mut writer) = stream.into_split();
        let first: AppToBroker =
            tokio::time::timeout(REGISTRATION_TIMEOUT, read_frame(&mut reader))
                .await
                .context("app registration timed out")??;
        let AppToBroker::Register { registration } = first else {
            bail!("first app message must be registration");
        };
        if peer.credential_id != registration.app.id {
            write_frame(
                &mut writer,
                &BrokerToApp::RegistrationRejected {
                    message: "app credential does not match registered app ID".to_owned(),
                },
            )
            .await?;
            bail!("app credential does not match registration");
        }
        self.refresh_installed()
            .await
            .map_err(|error| anyhow!(error.message))?;
        let mismatch = if self.installed.is_some() {
            self.installed_apps()
                .ok_or_else(|| anyhow!("catalog lock unavailable"))?
                .get(&registration.app.id)
                .is_some_and(|installed| {
                    serde_json::to_vec(&registration).ok()
                        != serde_json::to_vec(&installed.registration).ok()
                })
        } else {
            false
        };
        if mismatch {
            write_frame(
                &mut writer,
                &BrokerToApp::RegistrationRejected {
                    message: "runtime catalog differs from installed manifest".into(),
                },
            )
            .await?;
            bail!("installed app contract mismatch");
        }
        let validators = match validate_registration(&registration) {
            Ok(validators) => validators,
            Err(error) => {
                write_frame(
                    &mut writer,
                    &BrokerToApp::RegistrationRejected {
                        message: error.to_string(),
                    },
                )
                .await?;
                return Err(error);
            }
        };

        let (sender, mut receiver) = mpsc::channel::<BrokerToApp>(64);
        let (disconnect, mut disconnected) = watch::channel(false);
        let registration = Arc::new(registration);
        let inserted = {
            let mut apps = self.state.apps.write().await;
            if apps.contains_key(&registration.app.id) || apps.len() >= MAX_CONNECTED_APPS {
                false
            } else {
                self.require_active(&peer)
                    .map_err(|_| anyhow!("app credential revoked"))?;
                let contracts = registration
                    .functions
                    .iter()
                    .map(|descriptor| {
                        Ok((
                            descriptor.id.clone(),
                            hex::encode(Sha256::digest(serde_json::to_vec(descriptor)?)),
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?;
                self.state
                    .store
                    .observe_contracts(&registration.app.id, &contracts)?;
                apps.insert(
                    registration.app.id.clone(),
                    RegisteredApp {
                        connection_id,
                        wire_version: peer.wire_version,
                        enrolled_name: peer.display_name.clone(),
                        secret_digest: peer.secret_digest,
                        registration: Arc::clone(&registration),
                        sender,
                        disconnect,
                        validators: Arc::new(validators),
                    },
                );
                true
            }
        };
        if !inserted {
            write_frame(
                &mut writer,
                &BrokerToApp::RegistrationRejected {
                    message: "an instance of this app is already connected".to_owned(),
                },
            )
            .await?;
            bail!("duplicate app connection");
        }
        if let Err(error) = write_frame(&mut writer, &BrokerToApp::Registered).await {
            self.remove_app(&registration.app.id, connection_id).await;
            return Err(error.into());
        }
        tracing::info!(app_id = %registration.app.id, "app connected");

        let (ack_sender, mut acknowledgements) = mpsc::channel::<CommitAck>(8);
        let write_loop = async move {
            loop {
                tokio::select! {
                    message = receiver.recv() => {
                        let Some(message) = message else { return Ok::<(), anyhow::Error>(()); };
                        match tokio::time::timeout(AUTH_TIMEOUT, write_frame(&mut writer, &message)).await? {
                            // InvalidData occurs before any write, so the connection can still serve other calls.
                            Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                                let BrokerToApp::Invoke { invocation } = message else { return Err(error.into()); };
                                self.handle_app_event(connection_id, InvocationEvent::Failed {
                                    invocation_id: invocation.invocation_id,
                                    code: "invalid_input".into(),
                                    message: "The call could not be delivered to the app".into(),
                                });
                            }
                            result => result?,
                        }
                    }
                    ack = acknowledgements.recv() => {
                        let Some(ack) = ack else { return Ok(()); };
                        tokio::time::timeout(AUTH_TIMEOUT, write_frame(&mut writer, &ack)).await??;
                    }
                }
            }
        };

        let read_loop = async {
            let mut rate = CommitRate::new(std::time::Instant::now());
            loop {
                let value = match read_frame::<_, Value>(&mut reader).await {
                    Ok(value) => value,
                    Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break Ok(()),
                    Err(error) => break Err(error.into()),
                };
                if peer.wire_version == 3
                    && value.get("type").and_then(Value::as_str) == Some("commit_report")
                {
                    let report: CommitReport = serde_json::from_value(value)?;
                    self.require_active(&peer)
                        .map_err(|_| anyhow!("app credential revoked"))?;
                    if !rate.allow(std::time::Instant::now()) {
                        break Err(anyhow!("commit report rate exceeded"));
                    }
                    let disposition =
                        self.persist_app_report(&peer, connection_id, report.invocation_id);
                    let ack = CommitAck {
                        kind: AckType::CommitReportAck,
                        invocation_id: report.invocation_id,
                        disposition,
                    };
                    tokio::time::timeout(AUTH_TIMEOUT, ack_sender.send(ack)).await??;
                    continue;
                }
                let message: AppToBroker = serde_json::from_value(value)?;
                match message {
                    AppToBroker::Event { event } => {
                        self.handle_app_event(connection_id, event);
                    }
                    AppToBroker::Register { .. } => break Err(anyhow!("app registered twice")),
                }
            }
        };
        let read_result = tokio::select! { result = read_loop => result, result = write_loop => result, _ = disconnected.changed() => Ok(()) };
        self.remove_app(&registration.app.id, connection_id).await;
        self.state
            .invocations
            .lock()
            .expect("invocation lock")
            .retain(|_, pending| {
                if pending.connection_id == connection_id {
                    self.state
                        .end_commit(pending.invocation_id, AuditOutcome::AppDisconnected);
                    false
                } else {
                    true
                }
            });
        tracing::info!(app_id = %registration.app.id, "app disconnected");
        read_result
    }

    pub(super) fn persist_app_report(
        &self,
        peer: &AuthenticatedPeer,
        connection_id: Uuid,
        id: Uuid,
    ) -> CommitDisposition {
        let mut ledger = self.state.commits.lock().expect("commit ledger lock");
        let entry = match ledger.report(
            id,
            &peer.credential_id,
            connection_id,
            std::time::Instant::now(),
        ) {
            Ok(entry) => entry,
            Err(disposition) => return disposition,
        };
        if entry.persisted {
            return CommitDisposition::AlreadyPersisted;
        }
        match self
            .state
            .store
            .persist_commit_report(&entry.identity, entry.terminal_outcome)
        {
            Ok(inserted) => {
                entry.persisted = true;
                if inserted {
                    CommitDisposition::Persisted
                } else {
                    CommitDisposition::AlreadyPersisted
                }
            }
            Err(_) => CommitDisposition::StorageUnavailable,
        }
    }

    pub(super) fn handle_app_event(&self, connection_id: Uuid, event: InvocationEvent) {
        if matches!(
            event,
            InvocationEvent::Completed { .. }
                | InvocationEvent::Failed { .. }
                | InvocationEvent::Cancelled { .. }
        ) {
            let pending = {
                let mut invocations = self.state.invocations.lock().expect("invocation lock");
                let request_id = invocations
                    .iter()
                    .find(|(_, pending)| {
                        pending.connection_id == connection_id
                            && pending.invocation_id == event.invocation_id()
                    })
                    .map(|(request_id, _)| *request_id);
                request_id.and_then(|id| invocations.remove(&id))
            };
            if let Some(pending) = pending {
                let _ = pending.result_sender.send(event);
            }
        }
    }

    pub(super) async fn remove_app(&self, app_id: &str, connection_id: Uuid) {
        let mut apps = self.state.apps.write().await;
        if apps
            .get(app_id)
            .is_some_and(|app| app.connection_id == connection_id)
        {
            // Installed workers exit when idle. Their catalog and credential
            // still identify the same app until refresh or revocation.
            let installed = self.installed_apps().is_some_and(|catalog| {
                catalog.get(app_id).is_some_and(|entry| {
                    let live = &apps[app_id];
                    entry.secret_digest == live.secret_digest
                        && serde_json::to_vec(entry.registration.as_ref()).is_ok_and(|expected| {
                            serde_json::to_vec(live.registration.as_ref())
                                .is_ok_and(|actual| actual == expected)
                        })
                })
            });
            apps.remove(app_id);
            if let Ok(mut policy) = self.policy() {
                if !installed {
                    policy.once.retain(|key, _| key.permission.app_id != app_id);
                    policy
                        .sessions
                        .retain(|key| key.permission.app_id != app_id);
                    policy.pending.retain(|_, pending| pending.app_id != app_id);
                }
            }
        }
    }

    pub(super) fn policy(&self) -> Result<PolicyGuard<'_>, BrokerError> {
        let policy =
            self.state.policy.lock().map_err(|_| {
                BrokerError::new("policy_unavailable", "Permission state is locked")
            })?;
        let before = pending_version(&policy);
        let mut policy = PolicyGuard {
            policy,
            changed: &self.state.pending_changed,
            before,
        };
        let now = now_unix_ms();
        policy
            .pending
            .retain(|_, pending| now.saturating_sub(pending.created_unix_ms) < CONSENT_TTL_MS);
        policy.invocation_times.retain(|_, times| {
            times
                .back()
                .is_some_and(|last| now.saturating_sub(*last) < 60_000)
        });
        Ok(policy)
    }

    pub(super) fn require_active(&self, peer: &AuthenticatedPeer) -> Result<(), BrokerError> {
        if peer.role == WireRole::App
            && self
                .state
                .store
                .installed_app_enabled(&peer.credential_id)
                .ok()
                .flatten()
                == Some(false)
        {
            return Err(BrokerError::new(
                "app_uninstalled",
                "Installed app is no longer available",
            ));
        }
        match self.state.store.credential(&peer.credential_id, peer.role) {
            Ok(Some(credential))
                if <[u8; 32]>::from(Sha256::digest(&credential.secret)) == peer.secret_digest =>
            {
                Ok(())
            }
            _ => Err(BrokerError::new(
                "credential_revoked",
                "The credential is no longer active",
            )),
        }
    }

    pub(super) fn cancel_matching(&self, matches: impl Fn(&PendingInvocation) -> bool) {
        let mut invocations = self.state.invocations.lock().expect("invocation lock");
        let ids: Vec<_> = invocations
            .iter()
            .filter(|(_, pending)| matches(pending))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(pending) = invocations.remove(&id) {
                self.state
                    .end_commit(pending.invocation_id, AuditOutcome::Cancelled);
                let _ = pending.app_sender.try_send(BrokerToApp::Cancel {
                    invocation_id: pending.invocation_id,
                    reason: "permission revoked".into(),
                });
                let _ = pending.result_sender.send(InvocationEvent::Cancelled {
                    invocation_id: pending.invocation_id,
                });
            }
        }
    }
}
