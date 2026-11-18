//! Development fixture for catalog generation and one on-demand background instance.
use anyhow::Result;
use clap::Parser;
use enzui_mcp_center::{
    AppClient, AppClientConfig, BrokerToApp, FunctionRisk, InvocationEvent,
    installed::InstalledManifest, protocol::*,
};
use serde_json::json;
use std::path::PathBuf;

#[derive(Parser)]
struct Arguments {
    #[arg(long)]
    export_manifest: bool,
    #[arg(long)]
    agent_background: bool,
}
fn registration() -> AppRegistration {
    let functions = [("notes.read",FunctionRisk::ReadOnly),("notes.write",FunctionRisk::Mutating),("mail.send",FunctionRisk::ExternalSideEffect),("mail.prepare_send",FunctionRisk::ExternalSideEffect)].into_iter().map(|(id,risk)| FunctionDescriptor {
        id:id.into(), title:id.into(), description:format!("Development fixture {id}"),
        input_schema:json!({"type":"object","properties":{"value":{"type":"string","maxLength":128}},"additionalProperties":false}),
        output_schema:json!({"type":"object","properties":{"value":{"type":"string"},"state":{"type":"string"}},"additionalProperties":false}),
        risk, allowed_consent:vec![ConsentScope::Once,ConsentScope::Session,ConsentScope::Always],
        required_capabilities:if id=="mail.prepare_send" { vec!["ui.user_review".into()] } else { vec![] },
        supports_cancellation:true, supports_progress:false,max_result_bytes:1024,
    }).collect();
    AppRegistration {
        app: AppMetadata {
            id: "org.enzui.LifecycleFixture".into(),
            name: "Installed fixture".into(),
            description: "Development-only lifecycle qualification".into(),
            version: "1".into(),
        },
        functions,
    }
}
#[tokio::main(flavor = "current_thread")]
#[allow(
    clippy::print_stdout,
    reason = "The manifest command emits its generated JSON on stdout."
)]
async fn main() -> Result<()> {
    let args = Arguments::parse();
    if args.export_manifest {
        println!(
            "{}",
            serde_json::to_string_pretty(&InstalledManifest {
                schema: 1,
                registration: registration(),
                activation_unit: "enzui-agent-org.enzui.LifecycleFixture.service".into()
            })?
        );
        return Ok(());
    }
    anyhow::ensure!(
        args.agent_background,
        "fixture runs only in explicit background mode"
    );
    let credential = PathBuf::from(std::env::var("ENZUI_APP_CREDENTIAL")?);
    let socket = PathBuf::from(std::env::var("ENZUI_CENTER_SOCKET")?);
    let mut app = AppClient::connect(
        &AppClientConfig {
            socket_path: socket,
            credential_path: credential,
        },
        registration(),
    )
    .await?;
    let mut value = "available-without-window".to_owned();
    // No display, renderer, window, mail transport or send operation exists in this fixture.
    loop {
        let message = tokio::time::timeout(std::time::Duration::from_secs(60), app.next()).await;
        match message {
            Ok(Ok(BrokerToApp::Invoke { invocation })) => {
                let result = match invocation.function_id.as_str() {
                    "notes.write" => {
                        value = invocation.arguments["value"]
                            .as_str()
                            .unwrap_or_default()
                            .to_owned();
                        json!({"value":value})
                    }
                    "mail.prepare_send" => json!({"state":"awaiting_user"}),
                    "mail.send" => json!({"state":"fixture-never-sends"}),
                    _ => json!({"value":value}),
                };
                app.send_event(InvocationEvent::Completed {
                    invocation_id: invocation.invocation_id,
                    result,
                })
                .await?;
            }
            Ok(Ok(BrokerToApp::Cancel { .. })) => {}
            _ => break,
        }
    }
    Ok(())
}
