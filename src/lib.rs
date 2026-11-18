//! Per-user capability broker with credential-bound routing and consent.

/// Authenticated app connections and invocation event delivery.
pub mod app_client;
/// Credential-bound authorization and routing for local application capabilities.
pub mod broker;
pub mod commit_reports;
/// Private runtime and persistent-state paths for the broker.
pub mod config;
/// Direction-separated HMAC proofs bound to the complete authentication transcript.
pub mod crypto;
/// Length-prefixed JSON frames with a fixed allocation limit.
pub mod framing;
/// Admission and activation of reviewed installed application manifests.
pub mod installed;
/// Four progressively discovered MCP tools over the authenticated broker connection.
pub mod mcp;
/// Versioned messages shared by applications, agents and the control client.
pub mod protocol;
pub mod sandbox;
pub mod stdio;
/// Private credential, permission and audit persistence.
pub mod store;

pub use app_client::{AppClient, AppClientConfig, ConnectedApp};
pub use broker::{Broker, BrokerConfig};
pub use protocol::*;

mod background_policy;
