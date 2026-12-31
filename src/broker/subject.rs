//! What an approval prompt says a call will change.
//!
//! The app that owns the item answers, from its own data. Approval is bound to
//! the version it answered with, which the app checks again when it acts.

use super::*;
use crate::protocol::{FunctionRisk, SubjectRow};

/// A function whose calls the app can describe before the person is asked.
pub(super) const DESCRIBE_CAPABILITY: &str = "consent.describe";
/// The permission check needs the app's answer before it can ask the person.
pub(super) const SUBJECT_REQUIRED: &str = "permission_changed";
/// An app refuses a call with this code when the approved item changed.
pub(super) const TARGET_CHANGED: &str = "target_changed";
/// Nobody was asked, and the same call can succeed in a moment.
pub(super) const TRY_AGAIN: &str = "try_again";
/// An app answers a description with these codes when it cannot look yet.
const NOT_YET: [&str; 3] = ["loading", "app_busy", "deadline_exceeded"];

/// How long a person waits for either the prompt or a refusal, including the
/// start of the app.
pub(super) const PROMPT_LIMIT: Duration = Duration::from_secs(12);
const MAX_ROWS: usize = 12;
const MAX_VALUE_CHARS: usize = 160;
const MAX_FULL_CHARS: usize = 4_000;

/// The app's answer as the prompt will show it.
#[derive(Clone, Debug, Default)]
pub(super) struct Described {
    pub(super) rows: Vec<SubjectRow>,
    /// The rows say everything the call changes.
    pub(super) complete: bool,
    /// The app cannot say what the call changes.
    pub(super) unknown: bool,
    pub(super) version: Option<String>,
    /// The app connection that answered.
    pub(super) connection_id: Uuid,
}

/// The item version a person approved one exact call for.
#[derive(Clone, Debug)]
pub(super) struct ApprovedSubject {
    version: String,
    /// A session grant bound to this item, so every use is checked.
    session: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    rows: Vec<AnswerRow>,
    complete: bool,
    version: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerRow {
    label: String,
    value: String,
    /// The value is a name or text somebody wrote.
    #[serde(default)]
    quoted: bool,
    /// The app left out the end of the value.
    #[serde(default)]
    cut: bool,
}

impl Described {
    /// `None` for an answer no prompt can be built from.
    fn from_answer(result: Value, risk: FunctionRisk, connection_id: Uuid) -> Option<Self> {
        let answer = serde_json::from_value::<Answer>(result).ok()?;
        if !(1..=128).contains(&answer.version.len())
            || answer.rows.len() > MAX_ROWS
            || (answer.rows.is_empty() && risk == FunctionRisk::Destructive)
        {
            return None;
        }
        let mut complete = answer.complete && !answer.rows.is_empty();
        let rows = answer
            .rows
            .into_iter()
            .map(|row| {
                let shown = shown(&row);
                complete &= shown.1.is_none() && !row.cut;
                SubjectRow {
                    label: label(row.label),
                    value: shown.0,
                    full: shown.1,
                }
            })
            .collect();
        Some(Self {
            rows,
            complete,
            unknown: false,
            version: Some(answer.version),
            connection_id,
        })
    }
}

fn label(label: String) -> String {
    if (1..=32).contains(&label.len())
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
    {
        label
    } else {
        "item".to_owned()
    }
}

/// The value on one bounded line, and the longer text when that line leaves
/// something out.
fn shown(row: &AnswerRow) -> (String, Option<String>) {
    let visible = visible(&row.value);
    let line = |limit: usize| {
        let mut length = 0;
        let kept: String = visible
            .iter()
            .take_while(|piece| {
                length += piece.chars().count();
                length <= limit
            })
            .map(String::as_str)
            .collect();
        // The mark stands outside the quotation marks, where no name can put it.
        let cut = if length > limit || row.cut { "…" } else { "" };
        if row.quoted {
            (format!("“{kept}”{cut}"), length > limit)
        } else {
            (format!("{kept}{cut}"), length > limit)
        }
    };
    let (value, shortened) = line(MAX_VALUE_CHARS);
    (value, shortened.then(|| line(MAX_FULL_CHARS).0))
}

/// The characters of a text, with every one that would be invisible, reorder
/// the line or pass for something else spelled out. Mail and file names are
/// written by strangers, and two different names must not look the same.
fn visible(text: &str) -> Vec<String> {
    let text: Vec<char> = text.replace("\r\n", "\n").chars().collect();
    (0..text.len())
        .map(|at| {
            let c = text[at];
            let before = at.checked_sub(1).map(|at| text[at]);
            match c {
                ' ' if before.is_some_and(|c| c != ' ') && at + 1 < text.len() => " ".into(),
                ' ' => "␣".into(),
                '\n' => "⏎".into(),
                // These join letters and emoji; after anything else they only hide.
                '\u{200c}' | '\u{200d}' if before.is_some_and(|c| c >= '\u{600}') => c.into(),
                '\u{fe0e}' | '\u{fe0f}'
                    if before.is_some_and(|c| {
                        c >= '\u{a9}' || c.is_ascii_digit() || matches!(c, '#' | '*')
                    }) =>
                {
                    c.into()
                }
                '␣'
                | '⏎'
                | '\u{ad}'
                | '\u{34f}'
                | '\u{61c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{17b4}'
                | '\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e0fff}' => format!("[U+{:04X}]", c as u32),
                c if c.is_control() || c.is_whitespace() => format!("[U+{:04X}]", c as u32),
                c => c.into(),
            }
        })
        .collect()
}

/// Whether the person must be told the item before being asked about `function`.
pub(super) fn describes(function: &FunctionDescriptor) -> bool {
    matches!(
        function.risk,
        FunctionRisk::Mutating | FunctionRisk::Destructive
    ) && function
        .required_capabilities
        .iter()
        .any(|capability| capability == DESCRIBE_CAPABILITY)
}

pub(super) fn try_again() -> BrokerError {
    BrokerError::new(
        TRY_AGAIN,
        "The app is still starting or busy. Nothing was done and nobody was asked. Make the same call again.",
    )
}

impl EphemeralPolicy {
    /// Drops what was granted for this process's lifetime to matching calls.
    pub(super) fn forget(&mut self, matches: impl Fn(&SessionPermissionKey) -> bool) {
        self.once.retain(|key, _| !matches(key));
        self.sessions.retain(|key| !matches(key));
        self.approved.retain(|key, _| !matches(key));
    }

    /// The item version the call `key` was approved for.
    pub(super) fn approved_subject(&mut self, key: &SessionPermissionKey) -> Option<String> {
        let approved = self.approved.get(key).cloned()?;
        if !approved.session {
            self.approved.remove(key);
        }
        Some(approved.version)
    }
}

impl Broker {
    /// Asks the app what this call changes, when the person is about to be
    /// asked about it and is not being asked already.
    ///
    /// # Errors
    /// The refusals the call itself would get, `try_again` when the app did not
    /// answer, and one answer for every reason the app gives.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keeps the complete credential, session and function binding explicit at the authorization boundary."
    )]
    pub(super) async fn describe(
        &self,
        request_id: Uuid,
        peer: &AuthenticatedPeer,
        session_id: Uuid,
        app_id: &str,
        function_id: &str,
        arguments: &Value,
        require_once: bool,
        expected_manifest: Option<&str>,
        deadline: tokio::time::Instant,
    ) -> Result<Option<Described>, BrokerError> {
        let Some(app) = self.state.apps.read().await.get(app_id).cloned() else {
            return Ok(None);
        };
        // Arguments written for another contract may mean something else.
        if expected_manifest.is_some_and(|expected| agent::manifest_digest(&app) != expected) {
            return Err(agent::manifest_changed());
        }
        // The call itself reports an unknown function, a policy or an argument problem.
        let Ok(function) = function(&app, function_id) else {
            return Ok(None);
        };
        if !describes(function)
            || self.review_policy(function).is_err()
            || !app.validators[function_id].0.is_valid(arguments)
        {
            return Ok(None);
        }
        match self.authorize(
            request_id,
            peer,
            session_id,
            &app,
            function,
            &arguments_digest(arguments),
            arguments_preview(arguments),
            false,
            require_once,
            None,
        ) {
            Ok(()) => return Ok(None),
            Err(error) if error.code == SUBJECT_REQUIRED => {}
            Err(error) => return Err(error),
        }
        let timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
        let id = Uuid::new_v4();
        let app_invocation_id = Uuid::new_v4();
        let (result_sender, result) = oneshot::channel();
        let _guard = {
            let mut invocations = self.state.invocations.lock().expect("invocation lock");
            let Ok(permit) = app.sender.try_reserve() else {
                return Err(try_again());
            };
            if invocations.len() >= MAX_CONCURRENT_INVOCATIONS {
                return Err(BrokerError::new(
                    "broker_busy",
                    "The broker has reached its concurrent invocation limit",
                ));
            }
            invocations.insert(
                id,
                PendingInvocation {
                    target_rule: None,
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
            permit.send(BrokerToApp::Describe {
                invocation: Invocation {
                    invocation_id: app_invocation_id,
                    function_id: function_id.to_owned(),
                    arguments: arguments.clone(),
                    caller: AgentCaller {
                        credential_id: peer.credential_id.clone(),
                        display_name: peer.display_name.clone(),
                        session_id,
                    },
                    deadline_unix_ms: now_unix_ms()
                        .saturating_add(timeout.as_millis().try_into().unwrap_or(u64::MAX)),
                    idempotency_key: None,
                    approved_subject: None,
                },
            });
            InvocationGuard {
                state: Arc::clone(&self.state),
                id,
                app_invocation_id,
            }
        };
        match tokio::time::timeout_at(deadline, result).await {
            Ok(Ok(InvocationEvent::Completed { result, .. })) => {
                Described::from_answer(result, function.risk, app.connection_id)
                    .map(Some)
                    .ok_or_else(try_again)
            }
            Ok(Ok(InvocationEvent::Failed { code, .. })) if !NOT_YET.contains(&code.as_str()) => {
                self.state.store.audit(
                    request_id,
                    &peer.credential_id,
                    app_id,
                    function_id,
                    AuditOutcome::AppError,
                );
                // The app's reason could tell an agent without permission what exists.
                Err(BrokerError::new(
                    "target_unavailable",
                    "The app has no such item, or the item does not allow this change. Nobody was asked. Read the item again and check the arguments.",
                ))
            }
            _ => Err(try_again()),
        }
    }

    /// Remembers which version of the item a positive decision was about.
    pub(super) fn bind_subject(
        policy: &mut EphemeralPolicy,
        pending: &PendingConsent,
        permission: PermissionKey,
        rule: Option<&str>,
        decision: ConsentDecision,
    ) -> Result<(), BrokerError> {
        let key = SessionPermissionKey {
            permission,
            session_id: pending.session_id,
            arguments: Some(target::once_key(
                pending.arguments_sha256.as_deref().unwrap_or_default(),
                rule,
            )),
        };
        let Some(version) = pending.subject_version.clone() else {
            policy.approved.remove(&key);
            return Ok(());
        };
        if policy.approved.len() >= MAX_EPHEMERAL_GRANTS {
            return Err(BrokerError::new("broker_busy", "Too many approvals"));
        }
        policy.approved.insert(
            key,
            ApprovedSubject {
                version,
                session: decision == ConsentDecision::Session
                    && pending.risk == FunctionRisk::Destructive,
            },
        );
        Ok(())
    }

    /// Drops the session grant of a call whose item changed, so the next
    /// attempt asks about the item as it is now.
    pub(super) fn forget_changed_subject(&self, key: &SessionPermissionKey, digest: &str) {
        if let Ok(mut policy) = self.policy()
            && policy.approved.remove(key).is_some()
        {
            policy.sessions.retain(|session| {
                session.permission != key.permission
                    || session.session_id != key.session_id
                    || session.arguments.as_deref() != Some(digest)
            });
        }
    }
}
