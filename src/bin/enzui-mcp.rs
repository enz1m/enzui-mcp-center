//! Authenticated local broker client.
use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use enzui_mcp_center::config;
use enzui_mcp_center::mcp::EnzuiMcpServer;
use enzui_mcp_center::protocol::CredentialKind;
use enzui_mcp_center::stdio::BoundedTransport;
use enzui_mcp_center::store::read_credential;
use rmcp::{ServiceExt, transport::stdio};

#[derive(Debug, Parser)]
#[command(version, about = "enzUI stdio MCP adapter")]
struct Arguments {
    /// Agent credential created by `enzui-center enroll agent`.
    #[arg(long, env = "ENZUI_AGENT_CREDENTIAL")]
    credential: PathBuf,

    /// Override the enzUI broker Unix socket.
    #[arg(long, env = "ENZUI_CENTER_SOCKET")]
    socket: Option<PathBuf>,
}

fn main() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(std::thread::available_parallelism().map_or(1, |cpus| cpus.get().min(2)))
        .enable_all()
        .build()?;
    let result = runtime.block_on(run());
    // Tokio stdio uses blocking OS reads/writes that cannot be cancelled. The
    // service and broker session are already closed by run(); do not wait for a
    // harness to close stdin (or drain stdout) before this process can exit.
    runtime.shutdown_timeout(std::time::Duration::from_millis(100));
    result
}

async fn run() -> Result<()> {
    let arguments = Arguments::parse();
    let credential = read_credential(&arguments.credential, CredentialKind::Agent)?;
    let socket = match arguments.socket {
        Some(socket) => socket,
        None => config::socket_path()?,
    };
    let (input, output) = stdio();
    let transport = BoundedTransport::new(input, output);
    let mut transport_stopped = transport.stopped();
    let server = EnzuiMcpServer::new(socket, credential);
    let service = server
        .clone()
        .serve(transport)
        .await
        .map_err(|_| anyhow::anyhow!("MCP initialization failed"))?;
    let cancellation = service.cancellation_token();
    let waiting = service.waiting();
    tokio::pin!(waiting);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let result = tokio::select! {
        result = &mut waiting => result,
        // EOF otherwise leaves request tokens live during the SDK's response
        // drain, delaying app cancellation until that timeout expires.
        () = async {
            // Drop the watch read guard before awaiting shutdown: close() must
            // be able to publish the stopped state again without a held lock.
            let _ = transport_stopped.wait_for(|stopped| *stopped).await;
        } => { cancellation.cancel(); waiting.await },
        _ = term.recv() => { cancellation.cancel(); waiting.await },
        _ = tokio::signal::ctrl_c() => { cancellation.cancel(); waiting.await },
    };
    server.end_session().await;
    result.map_err(|_| anyhow::anyhow!("MCP service failed"))?;
    Ok(())
}
