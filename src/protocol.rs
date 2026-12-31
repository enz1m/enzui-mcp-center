//! Versioned messages shared by applications, agents and the control client.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// Default authenticated wire version for legacy connections.
pub const PROTOCOL_VERSION: u32 = 2;
/// On-disk credential schema version accepted during enrollment.
pub const CREDENTIAL_VERSION: u32 = 1;
/// Discovery page size when the caller supplies no limit.
pub const DEFAULT_PAGE_SIZE: u16 = 20;
/// Upper bound on discovery results in a single response.
pub const MAX_PAGE_SIZE: u16 = 100;
/// Maximum advertised functions admitted in one app registration.
pub const MAX_FUNCTIONS_PER_APP: usize = 256;
/// Maximum serialized JSON schema size admitted per function.
pub const MAX_SCHEMA_BYTES: usize = 128 * 1024;
/// Result byte allowance when a function advertises no custom bound.
pub const DEFAULT_RESULT_BYTES: u32 = 64 * 1024;
/// Maximum result byte allowance an app may advertise.
pub const MAX_RESULT_BYTES: u32 = 512 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum CredentialKind {
    Agent,
    App,
    Control,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct CredentialFile {
    pub version: u32,
    pub kind: CredentialKind,
    pub id: String,
    pub display_name: String,
    pub secret: String,
}

impl CredentialFile {
    /// # Errors
    /// Rejects a secret that is not valid hexadecimal.
    pub fn secret_bytes(&self) -> Result<Vec<u8>, hex::FromHexError> {
        hex::decode(&self.secret)
    }
}

impl std::fmt::Debug for CredentialFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialFile")
            .field("version", &self.version)
            .field("kind", &self.kind)
            .field("id", &self.id)
            .field("display_name", &self.display_name)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum WireRole {
    Agent,
    App,
    Control,
}

impl WireRole {
    /// Returns the stable wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::App => "app",
            Self::Control => "control",
        }
    }

    /// Returns the credential class admitted for this connection role.
    pub const fn credential_kind(self) -> CredentialKind {
        match self {
            Self::Agent => CredentialKind::Agent,
            Self::App => CredentialKind::App,
            Self::Control => CredentialKind::Control,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct Challenge {
    pub version: u32,
    pub nonce: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct Authenticate {
    pub version: u32,
    pub role: WireRole,
    pub credential_id: String,
    pub client_nonce: String,
    pub proof: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum AuthenticationResult {
    Accepted { display_name: String, proof: String },
    Rejected { message: String },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum FunctionRisk {
    ReadOnly,
    SensitiveRead,
    Mutating,
    Destructive,
    ExternalSideEffect,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum ConsentScope {
    Once,
    Session,
    Always,
}

/// How much of one app a person lets one agent use without asking. Each grant
/// includes the ones before it.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum AppGrant {
    Look,
    Change,
    Everything,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct FunctionDescriptor {
    pub id: String,
    pub title: String,
    pub description: String,
    pub input_schema: Value,
    pub output_schema: Value,
    pub risk: FunctionRisk,
    pub allowed_consent: Vec<ConsentScope>,
    #[serde(default)]
    pub required_capabilities: Vec<String>,
    #[serde(default)]
    pub supports_cancellation: bool,
    #[serde(default)]
    pub supports_progress: bool,
    #[serde(default = "default_result_bytes")]
    pub max_result_bytes: u32,
}

const fn default_result_bytes() -> u32 {
    DEFAULT_RESULT_BYTES
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct AppMetadata {
    pub id: String,
    pub name: String,
    pub description: String,
    pub version: String,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct AppRegistration {
    pub app: AppMetadata,
    pub functions: Vec<FunctionDescriptor>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum AppToBroker {
    Register { registration: AppRegistration },
    Event { event: InvocationEvent },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum BrokerToApp {
    Registered,
    RegistrationRejected { message: String },
    Invoke { invocation: Invocation },
    Describe { invocation: Invocation },
    Cancel { invocation_id: Uuid, reason: String },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct AgentCaller {
    pub credential_id: String,
    pub display_name: String,
    pub session_id: Uuid,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct Invocation {
    pub invocation_id: Uuid,
    pub function_id: String,
    pub arguments: Value,
    pub caller: AgentCaller,
    pub deadline_unix_ms: u64,
    pub idempotency_key: Option<String>,
    /// The version of the item the person approved this call for. Sent only to
    /// an app that describes its items.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_subject: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum InvocationEvent {
    Accepted {
        invocation_id: Uuid,
    },
    Progress {
        invocation_id: Uuid,
        completed: f32,
        message: Option<String>,
    },
    Completed {
        invocation_id: Uuid,
        result: Value,
    },
    Failed {
        invocation_id: Uuid,
        code: String,
        message: String,
    },
    Cancelled {
        invocation_id: Uuid,
    },
}

impl InvocationEvent {
    /// Returns the invocation identity shared by all event variants.
    pub const fn invocation_id(&self) -> Uuid {
        match self {
            Self::Accepted { invocation_id }
            | Self::Progress { invocation_id, .. }
            | Self::Completed { invocation_id, .. }
            | Self::Failed { invocation_id, .. }
            | Self::Cancelled { invocation_id } => *invocation_id,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct AgentRequest {
    pub request_id: Uuid,
    pub session_id: Uuid,
    pub operation: AgentOperation,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum AgentOperation {
    EndSession,
    ListApps {
        query: Option<String>,
        cursor: Option<String>,
        limit: u16,
    },
    ListFunctions {
        app_id: String,
        query: Option<String>,
        cursor: Option<String>,
        limit: u16,
    },
    InspectFunction {
        app_id: String,
        function_id: String,
    },
    Invoke {
        app_id: String,
        function_id: String,
        arguments: Value,
        idempotency_key: Option<String>,
        timeout_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_manifest: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        require_once: bool,
    },
    CancelInvocation {
        invocation_id: Uuid,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct AgentResponse {
    pub request_id: Uuid,
    pub result: Result<AgentPayload, BrokerError>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum AgentPayload {
    SessionEnded,
    Apps {
        apps: Vec<AppSummary>,
        next_cursor: Option<String>,
    },
    Functions {
        app_id: String,
        functions: Vec<FunctionSummary>,
        next_cursor: Option<String>,
    },
    Function {
        app_id: String,
        function: FunctionDescriptor,
        manifest: String,
    },
    Invocation {
        app_id: String,
        function_id: String,
        result: Value,
    },
    Cancelled {
        #[schemars(with = "String")]
        invocation_id: Uuid,
    },
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct AppSummary {
    pub id: String,
    pub name: String,
    pub description: String,
    pub function_count: usize,
    pub installed: bool,
    pub running: bool,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct FunctionSummary {
    pub id: String,
    pub title: String,
    pub description: String,
    pub risk: FunctionRisk,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct BrokerError {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, Value>,
}

impl BrokerError {
    /// Creates a bounded public error without private implementation details.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: BTreeMap::new(),
        }
    }

    #[must_use]
    /// Attaches structured public context to the returned error.
    pub fn detail(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }
}

/// Audit page size when the control caller supplies no limit.
pub const DEFAULT_AUDIT_PAGE_SIZE: u16 = 50;
/// Maximum audit records returned by one request.
pub const MAX_AUDIT_PAGE_SIZE: u16 = 100;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum ControlRequest {
    ListInstalledApps,
    GetInteractionPolicy,
    SetInteractionPolicy {
        require_user_review: bool,
    },
    RevokeCredential {
        credential_id: String,
    },
    ListCredentials,
    ListPending,
    /// Return the pending consents once they differ from `since` (the version
    /// a previous reply carried), or when `timeout_ms` passes. A consent
    /// dialog can wait here instead of polling `list_pending`.
    WaitPending {
        since: Option<u64>,
        timeout_ms: u32,
    },
    Decide {
        request_id: Uuid,
        decision: ConsentDecision,
    },
    ListPermissions,
    RevokePermission {
        agent_id: String,
        app_id: String,
        function_id: String,
    },
    /// Replace what the agent may do in the app without asking; `None` makes it ask.
    SetAppGrant {
        agent_id: String,
        app_id: String,
        grant: Option<AppGrant>,
    },
    ListAudit {
        cursor: Option<u64>,
        limit: u16,
        agent_id: Option<String>,
        app_id: Option<String>,
        function_id: Option<String>,
        outcome: Option<AuditOutcome>,
    },
    ClearAudit {
        before_unix_ms: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum ConsentDecision {
    Once,
    Session,
    Always,
    Deny,
    Never,
    AppLook,
    AppChange,
    AppEverything,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct PendingConsent {
    pub request_id: Uuid,
    pub agent_id: String,
    pub agent_name: String,
    pub session_id: Uuid,
    pub app_id: String,
    pub app_name: String,
    pub function_id: String,
    pub function_title: String,
    pub function_description: String,
    pub risk: FunctionRisk,
    pub allowed_consent: Vec<ConsentScope>,
    pub created_unix_ms: u64,
    /// Lowercase hex SHA-256 of the sorted-key JSON arguments a `once` grant
    /// (and a `session` grant for a destructive function) is bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments_sha256: Option<String>,
    /// The call's arguments as the consent prompt shows them: pretty JSON,
    /// complete or refused before prompting. Only the control role
    /// (the person's own consent UI) receives pending requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments_preview: Option<String>,
    /// App-wide grants the person may choose, smallest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_grants: Vec<AppGrant>,
    /// The agent's grant would cover this function, had the app offered it
    /// in this form when the person gave the grant.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub new_function: bool,
    /// The existing item the call changes, in the owning app's words: bounded
    /// single lines of untrusted text.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subject: Vec<SubjectRow>,
    /// The subject says everything the arguments do.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub subject_complete: bool,
    /// The app could not say which item the call changes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub subject_unknown: bool,
    #[serde(skip)]
    pub(crate) subject_version: Option<String>,
}

/// One line about the item a call changes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectRow {
    /// A lowercase token such as `mail` or `when`; the prompt words it.
    pub label: String,
    /// Text from the app's data, on one short line.
    pub value: String,
    /// The longer text, when `value` leaves out its end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct PermissionRecord {
    pub agent_id: String,
    pub agent_name: Option<String>,
    pub app_id: String,
    pub app_name: Option<String>,
    pub function_id: String,
    pub allowed: bool,
    pub updated_unix_ms: u64,
    /// Set when the record covers the app instead of one function.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_grant: Option<AppGrant>,
    /// The app-wide grants this record can be changed to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub available_grants: Vec<AppGrant>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct CredentialSummary {
    pub id: String,
    pub display_name: String,
    pub kind: CredentialKind,
    pub revoked: bool,
    pub created_unix_ms: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum AuditOutcome {
    PermissionRequired,
    PermissionDenied,
    InvalidArguments,
    Dispatched,
    Completed,
    AppError,
    Cancelled,
    Timeout,
    AppDisconnected,
    ResultTooLarge,
    InvalidAppResult,
}

impl AuditOutcome {
    /// Returns the stable wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PermissionRequired => "permission_required",
            Self::PermissionDenied => "permission_denied",
            Self::InvalidArguments => "invalid_arguments",
            Self::Dispatched => "dispatched",
            Self::Completed => "completed",
            Self::AppError => "app_error",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::AppDisconnected => "app_disconnected",
            Self::ResultTooLarge => "result_too_large",
            Self::InvalidAppResult => "invalid_app_result",
        }
    }
}

impl std::str::FromStr for AuditOutcome {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "permission_required" => Ok(Self::PermissionRequired),
            "permission_denied" => Ok(Self::PermissionDenied),
            "invalid_arguments" => Ok(Self::InvalidArguments),
            "dispatched" => Ok(Self::Dispatched),
            "completed" => Ok(Self::Completed),
            "app_error" => Ok(Self::AppError),
            "cancelled" => Ok(Self::Cancelled),
            "timeout" => Ok(Self::Timeout),
            "app_disconnected" => Ok(Self::AppDisconnected),
            "result_too_large" => Ok(Self::ResultTooLarge),
            "invalid_app_result" => Ok(Self::InvalidAppResult),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct AuditRecord {
    pub id: u64,
    pub request_id: Option<Uuid>,
    pub created_unix_ms: u64,
    pub agent_id: String,
    pub agent_name: Option<String>,
    pub app_id: String,
    pub app_name: Option<String>,
    pub function_id: String,
    pub outcome: AuditOutcome,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct ControlResponse {
    pub result: Result<ControlPayload, BrokerError>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub enum ControlPayload {
    InstalledApps {
        apps: Vec<InstalledAppStatus>,
    },
    InteractionPolicy {
        require_user_review: bool,
    },
    CredentialRevoked,
    Credentials {
        credentials: Vec<CredentialSummary>,
    },
    Pending {
        requests: Vec<PendingConsent>,
    },
    PendingVersion {
        requests: Vec<PendingConsent>,
        version: u64,
    },
    Permissions {
        permissions: Vec<PermissionRecord>,
    },
    Audit {
        records: Vec<AuditRecord>,
        next_cursor: Option<u64>,
    },
    AuditCleared {
        deleted: u64,
    },
    Decided,
    Revoked,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    missing_docs,
    reason = "Serialized fields and variants are specified in docs/IPC_PROTOCOL.md and the generated MCP schemas."
)]
pub struct InstalledAppStatus {
    pub id: String,
    pub name: String,
    pub connected: bool,
    pub activation_unit: String,
}
