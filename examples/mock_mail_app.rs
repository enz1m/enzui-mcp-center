//! Authenticated local broker client.
use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use enzui_mcp_center::config;
use enzui_mcp_center::{
    AppClient, AppClientConfig, AppMetadata, AppRegistration, BrokerToApp, ConsentScope,
    FunctionDescriptor, FunctionRisk, InvocationEvent,
};
use serde_json::json;

#[derive(Debug, Parser)]
struct Arguments {
    #[arg(long)]
    credential: PathBuf,
    #[arg(long)]
    socket: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let arguments = Arguments::parse();
    let socket_path = match arguments.socket {
        Some(path) => path,
        None => config::socket_path()?,
    };
    let registration = AppRegistration {
        app: AppMetadata {
            id: "org.enzui.MockMail".to_owned(),
            name: "Mock Mail".to_owned(),
            description: "Development-only mail function example".to_owned(),
            version: "0.1.0".to_owned(),
        },
        functions: vec![FunctionDescriptor {
            id: "list_emails".to_owned(),
            title: "List emails".to_owned(),
            description: "Lists email summaries in a bounded date range".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "after": { "type": "string", "format": "date-time" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 20 }
                },
                "required": ["limit"],
                "additionalProperties": false
            }),
            output_schema: json!({
                "type": "object",
                "properties": {
                    "emails": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string" },
                                "subject": { "type": "string" }
                            },
                            "required": ["id", "subject"],
                            "additionalProperties": false
                        }
                    },
                    "next_cursor": { "type": ["string", "null"] }
                },
                "required": ["emails", "next_cursor"],
                "additionalProperties": false
            }),
            risk: FunctionRisk::SensitiveRead,
            allowed_consent: vec![
                ConsentScope::Once,
                ConsentScope::Session,
                ConsentScope::Always,
            ],
            required_capabilities: vec!["network".to_owned()],
            supports_cancellation: true,
            supports_progress: false,
            max_result_bytes: 16 * 1024,
        }],
    };
    let mut app = AppClient::connect(
        &AppClientConfig {
            socket_path,
            credential_path: arguments.credential,
        },
        registration,
    )
    .await?;

    loop {
        match app.next().await? {
            BrokerToApp::Invoke { invocation } => {
                if invocation.deadline_unix_ms <= enzui_mcp_center::store::now_unix_ms() {
                    app.send_event(InvocationEvent::Cancelled {
                        invocation_id: invocation.invocation_id,
                    })
                    .await?;
                    continue;
                }
                app.send_event(InvocationEvent::Completed {
                    invocation_id: invocation.invocation_id,
                    result: json!({
                        "emails": [{ "id": "example-1", "subject": "Example message" }],
                        "next_cursor": null
                    }),
                })
                .await?;
            }
            // This mock completes synchronously. A later cancellation names
            // already-terminal work and must not emit a second terminal event.
            BrokerToApp::Cancel { .. } => {}
            BrokerToApp::Registered | BrokerToApp::RegistrationRejected { .. } => {}
        }
    }
}
