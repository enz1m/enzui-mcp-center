//! Version3 side-effect metadata. A report records an app's assertion, never
//! verifies the effect or changes the original invocation result.
use std::collections::HashMap;
use std::time::{Duration, Instant};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::protocol::{AuditOutcome, FunctionRisk};

/// Maximum retained in-flight and recently ended invocation identities.
pub const MAX_COMMIT_IDENTITIES: usize = 1024;
/// Time an ended invocation remains eligible for a late commit report.
pub const COMMIT_RETENTION: Duration = Duration::from_secs(600);
/// Maximum persisted commit records returned in one page.
pub const MAX_COMMIT_PAGE_SIZE: u16 = 100;
/// Capabilities signed into version-3 broker authentication proofs.
pub const COMMIT_CAPABILITIES: [&str; 2] =
    ["app_commit_reports_v1", "agent_commit_report_history_v1"];

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct AuthenticationAcceptedV3 {
    pub status: AcceptedStatus,
    pub display_name: String,
    pub proof: String,
    pub wire_version: u32,
    pub capabilities: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum AcceptedStatus {
    Accepted,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum ReportType {
    CommitReport,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct CommitReport {
    #[serde(rename = "type")]
    pub kind: ReportType,
    pub invocation_id: Uuid,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum AckType {
    CommitReportAck,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct CommitAck {
    #[serde(rename = "type")]
    pub kind: AckType,
    pub invocation_id: Uuid,
    pub disposition: CommitDisposition,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum QueryOperation {
    ListCommitReports,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct CommitQuery {
    pub operation: QueryOperation,
    pub cursor: Option<u64>,
    pub limit: u16,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct AgentCommitQuery {
    pub request_id: Uuid,
    pub session_id: Uuid,
    pub operation: CommitQuery,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum PageType {
    CommitReports,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct CommitPage {
    #[serde(rename = "type")]
    pub kind: PageType,
    pub reports: Vec<CommitRecord>,
    pub next_cursor: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum CommitDisposition {
    Persisted,
    AlreadyPersisted,
    UnknownInvocation,
    Expired,
    Refused,
    StorageUnavailable,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct CommitIdentity {
    #[schemars(with = "String")]
    pub invocation_id: Uuid,
    #[schemars(with = "String")]
    pub request_id: Uuid,
    pub agent_id: String,
    pub app_id: String,
    pub function_id: String,
    #[schemars(with = "String")]
    pub session_id: Uuid,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct CommitRecord {
    pub id: u64,
    pub identity: CommitIdentity,
    pub reported_unix_ms: u64,
    pub terminal_outcome: Option<AuditOutcome>,
}

#[derive(Clone, Debug)]
/// Retained app connection and terminal state for one admitted invocation.
pub struct CommitEntry {
    /// Original authorization binding for this invocation.
    pub identity: CommitIdentity,
    /// Connection that alone may report this invocation's effects.
    pub connection_id: Uuid,
    /// Recorded terminal outcome, absent while the invocation remains live.
    pub terminal_outcome: Option<AuditOutcome>,
    /// Whether the app report reached durable broker storage.
    pub persisted: bool,
    ended: Option<Instant>,
}

#[derive(Default)]
/// Bounded invocation identities eligible for app-reported commit persistence.
pub struct CommitLedger {
    entries: HashMap<Uuid, CommitEntry>,
}

impl CommitLedger {
    /// Returns an ended invocation's outcome and persistence status, when tracked.
    pub fn terminal(&self, id: Uuid) -> Option<(AuditOutcome, bool)> {
        let entry = self.entries.get(&id)?;
        entry
            .terminal_outcome
            .map(|outcome| (outcome, entry.persisted))
    }
    /// Marks a tracked report as unpersisted after a storage failure.
    pub fn invalidate_persistence(&mut self, id: Uuid) {
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.persisted = false;
        }
    }
    /// Prunes expired entries and checks the identity bound.
    pub fn has_capacity(&mut self, now: Instant) -> bool {
        self.prune(now);
        self.entries.len() < MAX_COMMIT_IDENTITIES
    }
    /// Checks capacity and refuses a duplicate invocation identity.
    pub fn can_admit(&mut self, id: Uuid, now: Instant) -> bool {
        self.has_capacity(now) && !self.entries.contains_key(&id)
    }
    /// Requires commit tracking for effectful functions on version-3 connections.
    pub fn tracks(wire_version: u32, risk: FunctionRisk) -> bool {
        wire_version == 3
            && matches!(
                risk,
                FunctionRisk::Mutating
                    | FunctionRisk::Destructive
                    | FunctionRisk::ExternalSideEffect
            )
    }

    fn expired(entry: &CommitEntry, now: Instant) -> bool {
        entry
            .ended
            .is_some_and(|ended| now.saturating_duration_since(ended) >= COMMIT_RETENTION)
    }

    /// Retires only ended entries whose report retention period has elapsed.
    pub fn prune(&mut self, now: Instant) {
        self.entries.retain(|_, entry| !Self::expired(entry, now));
    }

    /// Must run before consuming Once consent or delivering the invocation.
    /// # Errors
    /// Refuses duplicate invocation identities or a ledger whose bounded capacity is exhausted.
    pub fn admit(
        &mut self,
        identity: CommitIdentity,
        connection_id: Uuid,
        now: Instant,
    ) -> Result<(), CommitDisposition> {
        self.prune(now);
        if self.entries.len() >= MAX_COMMIT_IDENTITIES
            || self.entries.contains_key(&identity.invocation_id)
        {
            return Err(CommitDisposition::Refused);
        }
        self.entries.insert(
            identity.invocation_id,
            CommitEntry {
                identity,
                connection_id,
                terminal_outcome: None,
                persisted: false,
                ended: None,
            },
        );
        Ok(())
    }

    /// A terminal result is immutable, including after an app's late report.
    pub fn end(&mut self, id: Uuid, outcome: AuditOutcome, now: Instant) -> bool {
        if let Some(entry) = self.entries.get_mut(&id)
            && entry.ended.is_none()
        {
            entry.ended = Some(now);
            entry.terminal_outcome = Some(outcome);
            return true;
        }
        false
    }

    /// Admits a report only from its original app connection.
    ///
    /// # Errors
    /// Rejects unknown, expired or mismatched invocation and connection identities.
    pub fn report(
        &mut self,
        id: Uuid,
        app_id: &str,
        connection_id: Uuid,
        now: Instant,
    ) -> Result<&mut CommitEntry, CommitDisposition> {
        let Some(entry) = self.entries.get(&id) else {
            return Err(CommitDisposition::UnknownInvocation);
        };
        if entry.identity.app_id != app_id || entry.connection_id != connection_id {
            return Err(CommitDisposition::Refused);
        }
        if Self::expired(entry, now) {
            self.entries.remove(&id);
            return Err(CommitDisposition::Expired);
        }
        self.prune(now);
        self.entries
            .get_mut(&id)
            .ok_or(CommitDisposition::UnknownInvocation)
    }
}

/// Per app connection: every report costs a token, including rejected IDs and
/// duplicate reports. No timer, allocation or database write per token.
pub struct CommitRate {
    tokens: f64,
    updated: Instant,
}

impl CommitRate {
    /// Starts a report rate limiter with its initial burst allowance.
    pub fn new(now: Instant) -> Self {
        Self {
            tokens: 64.0,
            updated: now,
        }
    }

    /// Refills elapsed capacity and consumes one report token when available.
    pub fn allow(&mut self, now: Instant) -> bool {
        self.tokens = (self.tokens
            + now.saturating_duration_since(self.updated).as_secs_f64() * 32.0)
            .min(64.0);
        self.updated = now;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}
