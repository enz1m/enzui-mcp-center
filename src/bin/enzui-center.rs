//! Authenticated local broker client.
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use enzui_mcp_center::app_client::connect_authenticated;
use enzui_mcp_center::config;
use enzui_mcp_center::crypto::make_credential;
use enzui_mcp_center::framing::{read_frame, write_frame};
use enzui_mcp_center::protocol::{
    AuditOutcome, CREDENTIAL_VERSION, ConsentDecision, ControlPayload, ControlRequest,
    ControlResponse, CredentialFile, CredentialKind, DEFAULT_AUDIT_PAGE_SIZE, WireRole,
};
use enzui_mcp_center::store::{Store, read_credential, write_credential};
use enzui_mcp_center::{Broker, BrokerConfig};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

const CONTROL_ID: &str = "control";
const ASSISTANT_ID: &str = "dev.enzim.Assistant";

#[derive(Debug, Parser)]
#[command(version, about = "Per-user enzUI agent capability broker")]
struct Arguments {
    #[command(subcommand)]
    command: Command,

    /// Trusted package catalog directories (defaults to /usr/share/enzui/agent-apps).
    #[arg(long, global = true)]
    app_manifest_dir: Vec<PathBuf>,

    /// Owner-only opt-in to background external effects; user review is required by default.
    #[arg(long, global = true)]
    allow_background_external_effects: bool,

    /// Confine broker writes to its private state/runtime directories.
    #[arg(long, global = true)]
    sandbox_filesystem: bool,

    /// Override the broker database path.
    #[arg(long, global = true, env = "ENZUI_CENTER_DATABASE")]
    database: Option<PathBuf>,

    /// Override the broker Unix socket path.
    #[arg(long, global = true, env = "ENZUI_CENTER_SOCKET")]
    socket: Option<PathBuf>,

    /// Override the broker control credential path.
    #[arg(long, global = true, env = "ENZUI_CONTROL_CREDENTIAL")]
    control_credential: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// List package-installed capabilities without launching applications.
    InstalledApps,
    /// Inspect or explicitly change the owner-only external-action review policy.
    InteractionPolicy {
        #[arg(long)]
        require_user_review: Option<bool>,
    },
    /// Revoke an enrolled app or agent and cancel its live invocations.
    RevokeCredential { credential_id: String },
    /// List enrolled identities without exposing credential secrets.
    Credentials,
    /// Inspect or clear metadata-only invocation history.
    History {
        #[command(subcommand)]
        command: HistoryCommand,
    },
    /// Initialize state and create the local control credential.
    Init,
    /// Run the broker daemon in the foreground.
    Run {
        /// Provision the built-in enzimOS Assistant identity in the broker state directory.
        #[arg(long)]
        with_desktop_assistant: bool,
    },
    /// Create a separately revocable app or agent credential.
    Enroll {
        #[arg(value_enum)]
        kind: EnrollmentKind,
        /// Stable ID. App credential IDs must equal the app ID.
        #[arg(long)]
        id: Option<String>,
        /// Human-readable name shown in consent UI.
        #[arg(long, required_unless_present = "repair")]
        name: Option<String>,
        /// Credential file path supplied only to this app/harness.
        #[arg(long)]
        output: PathBuf,
        /// Register the existing file only if its ID has no enrollment record.
        #[arg(long, requires = "id")]
        repair: bool,
    },
    /// Inspect and update invocation permissions through the running daemon.
    Permissions {
        #[command(subcommand)]
        command: PermissionCommand,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum EnrollmentKind {
    Agent,
    App,
}

#[derive(Debug, Subcommand)]
enum HistoryCommand {
    /// List newest activity first with bounded cursor pagination.
    List {
        #[arg(long)]
        cursor: Option<u64>,
        #[arg(long, default_value_t = DEFAULT_AUDIT_PAGE_SIZE)]
        limit: u16,
        #[arg(long)]
        agent_id: Option<String>,
        #[arg(long)]
        app_id: Option<String>,
        #[arg(long)]
        function_id: Option<String>,
        #[arg(long, value_enum)]
        outcome: Option<CliAuditOutcome>,
    },
    /// Delete activity metadata, either all rows or rows older than a timestamp.
    Clear {
        #[arg(
            long,
            conflicts_with = "before_unix_ms",
            required_unless_present = "before_unix_ms"
        )]
        all: bool,
        #[arg(long)]
        before_unix_ms: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliAuditOutcome {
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

impl From<CliAuditOutcome> for AuditOutcome {
    fn from(value: CliAuditOutcome) -> Self {
        match value {
            CliAuditOutcome::PermissionRequired => Self::PermissionRequired,
            CliAuditOutcome::PermissionDenied => Self::PermissionDenied,
            CliAuditOutcome::InvalidArguments => Self::InvalidArguments,
            CliAuditOutcome::Dispatched => Self::Dispatched,
            CliAuditOutcome::Completed => Self::Completed,
            CliAuditOutcome::AppError => Self::AppError,
            CliAuditOutcome::Cancelled => Self::Cancelled,
            CliAuditOutcome::Timeout => Self::Timeout,
            CliAuditOutcome::AppDisconnected => Self::AppDisconnected,
            CliAuditOutcome::ResultTooLarge => Self::ResultTooLarge,
            CliAuditOutcome::InvalidAppResult => Self::InvalidAppResult,
        }
    }
}

#[derive(Debug, Subcommand)]
enum PermissionCommand {
    /// List calls waiting for user approval.
    Pending,
    /// Resolve a pending call. The agent retries after approval.
    Decide {
        request_id: Uuid,
        #[arg(value_enum)]
        decision: CliDecision,
    },
    /// List persistent allow/deny rules.
    List,
    /// Delete one persistent rule so it prompts again.
    Revoke {
        agent_id: String,
        app_id: String,
        function_id: String,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliDecision {
    Once,
    Session,
    Always,
    Deny,
    Never,
    AppLook,
    AppChange,
    AppEverything,
}

impl From<CliDecision> for ConsentDecision {
    fn from(value: CliDecision) -> Self {
        match value {
            CliDecision::Once => Self::Once,
            CliDecision::Session => Self::Session,
            CliDecision::Always => Self::Always,
            CliDecision::Deny => Self::Deny,
            CliDecision::Never => Self::Never,
            CliDecision::AppLook => Self::AppLook,
            CliDecision::AppChange => Self::AppChange,
            CliDecision::AppEverything => Self::AppEverything,
        }
    }
}

fn main() -> Result<()> {
    let arguments = Arguments::parse();
    if arguments.sandbox_filesystem && matches!(arguments.command, Command::Run { .. }) {
        let database = arguments
            .database
            .clone()
            .map_or_else(config::database_path, Ok)?;
        let socket = arguments
            .socket
            .clone()
            .map_or_else(config::socket_path, Ok)?;
        let control = arguments
            .control_credential
            .clone()
            .map_or_else(config::control_credential_path, Ok)?;
        let roots = [
            config::parent_directory(&database)?,
            config::parent_directory(&socket)?,
            config::parent_directory(&control)?,
        ];
        for root in &roots {
            config::ensure_private_dir(root)?;
        }
        enzui_mcp_center::sandbox::restrict_writes(&roots)?;
    }
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(std::thread::available_parallelism().map_or(1, |cpus| cpus.get().min(2)))
        .enable_all()
        .build()?
        .block_on(run(arguments))
}
#[allow(
    clippy::print_stdout,
    reason = "The control CLI emits requested status and JSON results on stdout."
)]
async fn run(arguments: Arguments) -> Result<()> {
    let database = match arguments.database {
        Some(path) => path,
        None => config::database_path()?,
    };
    let socket = || {
        arguments
            .socket
            .clone()
            .map_or_else(config::socket_path, Ok)
    };
    let control_path = match arguments.control_credential {
        Some(path) => path,
        None => config::control_credential_path()?,
    };

    match arguments.command {
        Command::Init => {
            let store = Store::open(&database)?;
            initialize_control(&store, &control_path)?;
            println!("initialized {}", database.display());
        }
        Command::Run {
            with_desktop_assistant,
        } => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
                )
                .with_writer(std::io::stderr)
                .init();
            let store = Store::open(&database)?;
            initialize_control(&store, &control_path)?;
            if with_desktop_assistant
                && let Err(error) =
                    initialize_assistant(&store, config::parent_directory(&database)?)
            {
                tracing::warn!(%error, "built-in Assistant credential unavailable");
            }
            drop(store);
            Broker::new(BrokerConfig {
                socket_path: socket()?,
                database_path: database,
            })?
            .with_installed_apps_and_flatpaks(
                if arguments.app_manifest_dir.is_empty() {
                    vec![PathBuf::from("/usr/share/enzui/agent-apps")]
                } else {
                    arguments.app_manifest_dir.clone()
                },
                // Explicit manifest roots exclude the packaged system Flatpak catalog.
                if arguments.app_manifest_dir.is_empty() {
                    vec![PathBuf::from("/var/lib/flatpak/app")]
                } else {
                    Vec::new()
                },
            )?
            .allow_background_external_effects(arguments.allow_background_external_effects)
            .run()
            .await?;
        }
        Command::InstalledApps => {
            let result =
                control_request(&socket()?, &control_path, ControlRequest::ListInstalledApps)
                    .await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::InteractionPolicy {
            require_user_review,
        } => {
            let request = require_user_review.map_or(
                ControlRequest::GetInteractionPolicy,
                |require_user_review| ControlRequest::SetInteractionPolicy {
                    require_user_review,
                },
            );
            let result = control_request(&socket()?, &control_path, request).await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::Enroll {
            kind,
            id,
            name,
            output,
            repair,
        } => {
            let kind = match kind {
                EnrollmentKind::Agent => CredentialKind::Agent,
                EnrollmentKind::App => CredentialKind::App,
            };
            if kind == CredentialKind::App && id.is_none() {
                bail!("app enrollment requires an explicit --id matching the app ID");
            }
            let id = id.unwrap_or_else(|| format!("agent-{}", Uuid::new_v4()));
            if repair {
                return repair_enrollment(&database, &output, kind, &id);
            }
            let store = Store::open(&database)?;
            let credential = make_credential(kind, id, name.expect("required unless repairing"));
            write_credential(&output, &credential)?;
            if let Err(error) = store.enroll(&credential) {
                let _ = std::fs::remove_file(&output);
                return Err(error);
            }
            println!(
                "enrolled {:?} {} at {}",
                kind,
                credential.id,
                output.display()
            );
        }
        Command::Permissions { command } => {
            let request = match command {
                PermissionCommand::Pending => ControlRequest::ListPending,
                PermissionCommand::Decide {
                    request_id,
                    decision,
                } => ControlRequest::Decide {
                    request_id,
                    decision: decision.into(),
                },
                PermissionCommand::List => ControlRequest::ListPermissions,
                PermissionCommand::Revoke {
                    agent_id,
                    app_id,
                    function_id,
                } => ControlRequest::RevokePermission {
                    agent_id,
                    app_id,
                    function_id,
                },
            };
            let payload = control_request(&socket()?, &control_path, request).await?;
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        Command::RevokeCredential { credential_id } => {
            let payload = control_request(
                &socket()?,
                &control_path,
                ControlRequest::RevokeCredential { credential_id },
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        Command::Credentials => {
            let payload =
                control_request(&socket()?, &control_path, ControlRequest::ListCredentials).await?;
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        Command::History { command } => {
            let request = match command {
                HistoryCommand::List {
                    cursor,
                    limit,
                    agent_id,
                    app_id,
                    function_id,
                    outcome,
                } => ControlRequest::ListAudit {
                    cursor,
                    limit,
                    agent_id,
                    app_id,
                    function_id,
                    outcome: outcome.map(Into::into),
                },
                HistoryCommand::Clear {
                    all: _,
                    before_unix_ms,
                } => ControlRequest::ClearAudit { before_unix_ms },
            };
            let payload = control_request(&socket()?, &control_path, request).await?;
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
    }
    Ok(())
}

fn repair_enrollment(database: &Path, path: &Path, kind: CredentialKind, id: &str) -> Result<()> {
    let credential = read_credential(path, kind)?;
    if credential.id != id {
        bail!("credential ID does not match the requested identity");
    }
    if !Store::has_enrollment(database, id)? {
        Store::open(database)?.enroll_if_new(&credential)?;
    }
    Ok(())
}

fn initialize_control(store: &Store, path: &Path) -> Result<()> {
    if path.exists() {
        let credential = read_credential(path, CredentialKind::Control)?;
        match store.credential(&credential.id, WireRole::Control)? {
            None => store.enroll(&credential)?,
            Some(stored) if stored.secret != credential.secret_bytes()? => {
                bail!("control credential does not match the enrolled secret")
            }
            Some(_) => {}
        }
        return Ok(());
    }
    if store.credential(CONTROL_ID, WireRole::Control)?.is_some() {
        bail!(
            "control credential is enrolled but {} is missing; restore it or use a fresh state database",
            path.display()
        );
    }
    let credential = make_credential(CredentialKind::Control, CONTROL_ID, "enzUI Control");
    write_credential(path, &credential)?;
    if let Err(error) = store.enroll(&credential) {
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

fn initialize_assistant(store: &Store, state_dir: &Path) -> Result<()> {
    if store.credential(ASSISTANT_ID, WireRole::Agent)?.is_none() {
        store.enroll_if_new(&make_credential(
            CredentialKind::Agent,
            ASSISTANT_ID,
            "Assistant",
        ))?;
    }
    let Some(stored) = store.credential(ASSISTANT_ID, WireRole::Agent)? else {
        return Ok(());
    };
    let agents = state_dir.join("agents");
    config::ensure_private_dir(&agents)?;
    let path = agents.join("dev.enzim.Assistant.credential.json");
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let credential = CredentialFile {
                version: CREDENTIAL_VERSION,
                kind: CredentialKind::Agent,
                id: stored.id,
                display_name: stored.display_name,
                secret: hex::encode(&stored.secret),
            };
            if let Err(error) = write_credential(&path, &credential)
                && error
                    .downcast_ref::<std::io::Error>()
                    .map(std::io::Error::kind)
                    != Some(std::io::ErrorKind::AlreadyExists)
            {
                return Err(error);
            }
        }
        status => {
            status?;
        }
    }
    let file = read_credential(&path, CredentialKind::Agent)?;
    if file.id != ASSISTANT_ID || file.secret_bytes()? != stored.secret {
        bail!("built-in Assistant credential does not match the enrolled identity");
    }
    Ok(())
}

async fn control_request(
    socket: &Path,
    credential_path: &Path,
    request: ControlRequest,
) -> Result<ControlPayload> {
    let credential = read_credential(credential_path, CredentialKind::Control)?;
    let mut stream = connect_authenticated(socket, &credential, WireRole::Control).await?;
    let response: ControlResponse =
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            write_frame(&mut stream, &request).await?;
            read_frame(&mut stream).await
        })
        .await??;
    response.result.map_err(|error| {
        anyhow::anyhow!("{}: {}", error.code, error.message)
            .context("broker rejected control request")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn repair_restores_missing_enrollment_and_respects_revocation() -> Result<()> {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let database = dir.path().join("center.db");
        let path = dir.path().join("clock.json");
        let kind = CredentialKind::Agent;
        let file = make_credential(kind, "clock", "Clock");
        write_credential(&path, &file)?;
        repair_enrollment(&database, &path, kind, &file.id)?;
        let store = Store::open(&database)?;
        let active = store
            .credential(&file.id, WireRole::Agent)?
            .expect("registered");
        assert!(active.secret == file.secret_bytes()?);
        assert!(store.revoke_credential(&file.id)?);
        repair_enrollment(&database, &path, kind, &file.id)?;
        assert!(store.credential(&file.id, WireRole::Agent)?.is_none());
        Ok(())
    }

    #[test]
    fn assistant_bootstrap_recovers_the_active_enrollment_without_reviving_revoked_identity()
    -> Result<()> {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let store = Store::open(&dir.path().join("center.db"))?;
        let path = dir
            .path()
            .join("agents/dev.enzim.Assistant.credential.json");

        initialize_assistant(&store, dir.path())?;
        let expected = read_credential(&path, CredentialKind::Agent)?;
        assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o600);
        initialize_assistant(&store, dir.path())?;
        assert_eq!(read_credential(&path, CredentialKind::Agent)?, expected);

        std::fs::remove_file(&path)?;
        initialize_assistant(&store, dir.path())?;
        assert_eq!(read_credential(&path, CredentialKind::Agent)?, expected);

        assert!(store.revoke_credential(ASSISTANT_ID)?);
        std::fs::remove_file(&path)?;
        initialize_assistant(&store, dir.path())?;
        assert!(!path.try_exists()?);
        assert!(store.credential(ASSISTANT_ID, WireRole::Agent)?.is_none());
        Ok(())
    }
}
