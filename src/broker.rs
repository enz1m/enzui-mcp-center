//! Credential-bound authorization and routing for local application capabilities.

mod agent;
mod control;
mod grants;
mod subject;
mod target;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use nix::unistd::Uid;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use uuid::Uuid;

pub(crate) use grants::{available as available_grants, contracts};

use crate::commit_reports::{
    AcceptedStatus, AckType, AgentCommitQuery, AuthenticationAcceptedV3, COMMIT_CAPABILITIES,
    CommitAck, CommitDisposition, CommitIdentity, CommitLedger, CommitPage, CommitQuery,
    CommitRate, CommitReport, PageType,
};
use crate::crypto::{ProofContext, random_hex, valid_nonce};
use crate::framing::{MAX_FRAME_BYTES, read_frame, write_frame};
use crate::protocol::{
    AgentCaller, AgentOperation, AgentPayload, AgentRequest, AgentResponse, AppRegistration,
    AppSummary, AppToBroker, AuditOutcome, Authenticate, AuthenticationResult, BrokerError,
    BrokerToApp, Challenge, ConsentDecision, ConsentScope, ControlPayload, ControlRequest,
    ControlResponse, FunctionDescriptor, FunctionSummary, Invocation, InvocationEvent,
    MAX_AUDIT_PAGE_SIZE, MAX_FUNCTIONS_PER_APP, MAX_PAGE_SIZE, MAX_RESULT_BYTES, MAX_SCHEMA_BYTES,
    PROTOCOL_VERSION, PendingConsent, WireRole,
};
use crate::store::{Store, now_unix_ms};

const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const REGISTRATION_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CALL_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_CONNECTIONS: usize = 128;
const MAX_CONNECTED_APPS: usize = 64;
// Leave connection capacity for discovery, consent and cancellation while calls wait.
const MAX_CONCURRENT_INVOCATIONS: usize = 48;
const MAX_PENDING_CONSENT: usize = 128;
const MAX_EPHEMERAL_GRANTS: usize = 4096;
const CONSENT_TTL_MS: u64 = 10 * 60 * 1000;
/// Longest a consent dialog's `wait_pending` call is held open.
const MAX_PENDING_WAIT: Duration = Duration::from_secs(30);
pub(crate) type AppValidators = BTreeMap<String, (jsonschema::Validator, jsonschema::Validator)>;

#[derive(Clone, Debug)]
/// Private socket and database locations for one broker instance.
pub struct BrokerConfig {
    /// Socket path protected by a retained single-instance lock.
    pub socket_path: PathBuf,
    /// Private SQLite database containing credentials, permissions and audit history.
    pub database_path: PathBuf,
}

#[derive(Clone)]
/// Shared authorization, connection and invocation state for one broker.
pub struct Broker {
    config: BrokerConfig,
    state: Arc<BrokerState>,
    installed: Option<Arc<Installed>>,
    /// One lock per app, so a slow start holds up only calls to that app.
    activation: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    cold_calls: Arc<tokio::sync::Semaphore>,
    require_user_review: Arc<std::sync::atomic::AtomicBool>,
}

type InstalledApps = Arc<BTreeMap<String, crate::installed::InstalledApp>>;

struct Installed {
    /// Held for a whole reload, and only on blocking threads.
    catalog: Mutex<crate::installed::InstalledCatalog>,
    /// The last loaded apps. Async handlers clone this under a short lock and
    /// so never wait for a reload in progress.
    apps: Mutex<InstalledApps>,
}

struct BrokerState {
    store: Store,
    apps: tokio::sync::RwLock<BTreeMap<String, RegisteredApp>>,
    invocations: Mutex<HashMap<Uuid, PendingInvocation>>,
    policy: Mutex<EphemeralPolicy>,
    /// Signalled whenever the set of pending consents changes.
    pending_changed: tokio::sync::Notify,
    commits: Mutex<CommitLedger>,
}

/// The policy lock; dropping it signals waiters if the pending consents changed.
struct PolicyGuard<'a> {
    policy: std::sync::MutexGuard<'a, EphemeralPolicy>,
    changed: &'a tokio::sync::Notify,
    before: u64,
}

impl std::ops::Deref for PolicyGuard<'_> {
    type Target = EphemeralPolicy;

    fn deref(&self) -> &EphemeralPolicy {
        &self.policy
    }
}

impl std::ops::DerefMut for PolicyGuard<'_> {
    fn deref_mut(&mut self) -> &mut EphemeralPolicy {
        &mut self.policy
    }
}

impl Drop for PolicyGuard<'_> {
    fn drop(&mut self) {
        if pending_version(&self.policy) != self.before {
            self.changed.notify_waiters();
        }
    }
}

/// A version of the pending consent set: equal sets give equal versions.
fn pending_version(policy: &EphemeralPolicy) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for id in policy.pending.keys() {
        id.hash(&mut hasher);
    }
    hasher.finish()
}

impl BrokerState {
    fn end_commit(&self, id: Uuid, outcome: AuditOutcome) {
        let mut ledger = self.commits.lock().expect("commit ledger lock");
        if !ledger.end(id, outcome, std::time::Instant::now()) {
            return;
        }
        let Some((original, true)) = ledger.terminal(id) else {
            return;
        };
        // A failed write leaves the caller's result intact and the report eligible to retry.
        if self.store.end_commit_report(id, original).is_err() {
            ledger.invalidate_persistence(id);
        }
    }
}

#[derive(Clone)]
struct RegisteredApp {
    connection_id: Uuid,
    wire_version: u32,
    enrolled_name: String,
    secret_digest: [u8; 32],
    registration: Arc<AppRegistration>,
    sender: mpsc::Sender<BrokerToApp>,
    disconnect: watch::Sender<bool>,
    validators: Arc<AppValidators>,
}

struct PendingInvocation {
    target_rule: Option<String>,
    invocation_id: Uuid,
    app_id: String,
    function_id: String,
    connection_id: Uuid,
    agent_id: String,
    session_id: Uuid,
    app_sender: mpsc::Sender<BrokerToApp>,
    result_sender: oneshot::Sender<InvocationEvent>,
}

#[derive(Default)]
struct EphemeralPolicy {
    once: HashMap<SessionPermissionKey, u32>,
    sessions: HashSet<SessionPermissionKey>,
    pending: BTreeMap<Uuid, PendingConsent>,
    invocation_times: HashMap<String, VecDeque<u64>>,
    /// Calls the person just declined (agent, app, function, session and
    /// exact arguments) until the unix-ms deadline: a retry of the same call
    /// is refused instead of opening the prompt again at once.
    declined: HashMap<SessionPermissionKey, u64>,
    /// The item each approved call was approved for, keyed like `once`.
    approved: HashMap<SessionPermissionKey, subject::ApprovedSubject>,
}

/// How long a declined call stays declined before it may ask again.
const DECLINE_COOLDOWN_MS: u64 = 60_000;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct PermissionKey {
    agent_id: String,
    app_id: String,
    function_id: String,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct SessionPermissionKey {
    permission: PermissionKey,
    session_id: Uuid,
    /// `arguments_digest` hex for argument-bound grants; `None` covers any arguments.
    arguments: Option<String>,
}

// A review must never silently omit the end of a proposed edit. Keep a
// separate aggregate budget for the complete pending-list control frame.
pub(crate) const ARGUMENTS_PREVIEW_LIMIT: usize = 256 * 1024;
pub(crate) fn arguments_preview(arguments: &Value) -> Option<String> {
    if arguments.as_object().is_some_and(serde_json::Map::is_empty) {
        return None;
    }
    serde_json::to_string_pretty(arguments).ok()
}

/// SHA-256 of JSON with object keys sorted at every level.
fn arguments_digest(arguments: &Value) -> String {
    fn canonical(value: &Value, out: &mut Vec<u8>) {
        match value {
            Value::Object(map) => {
                let mut entries = map.iter().collect::<Vec<_>>();
                entries.sort_by(|left, right| left.0.cmp(right.0));
                out.push(b'{');
                for (index, (key, value)) in entries.into_iter().enumerate() {
                    if index > 0 {
                        out.push(b',');
                    }
                    let _ = serde_json::to_writer(&mut *out, key);
                    out.push(b':');
                    canonical(value, out);
                }
                out.push(b'}');
            }
            Value::Array(values) => {
                out.push(b'[');
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        out.push(b',');
                    }
                    canonical(value, out);
                }
                out.push(b']');
            }
            scalar => {
                let _ = serde_json::to_writer(&mut *out, scalar);
            }
        }
    }
    let mut bytes = Vec::new();
    canonical(arguments, &mut bytes);
    hex::encode(Sha256::digest(&bytes))
}

#[derive(Clone, Debug)]
struct AuthenticatedPeer {
    credential_id: String,
    display_name: String,
    role: WireRole,
    secret_digest: [u8; 32],
    wire_version: u32,
}

// Client EOF and broker shutdown cancel work owned by the exchange.
struct InvocationGuard {
    state: Arc<BrokerState>,
    id: Uuid,
    app_invocation_id: Uuid,
}

impl Drop for InvocationGuard {
    fn drop(&mut self) {
        if let Ok(mut invocations) = self.state.invocations.lock()
            && invocations
                .get(&self.id)
                .is_some_and(|pending| pending.invocation_id == self.app_invocation_id)
            && let Some(pending) = invocations.remove(&self.id)
        {
            let _ = pending.app_sender.try_send(BrokerToApp::Cancel {
                invocation_id: pending.invocation_id,
                reason: "caller disconnected".to_owned(),
            });
        }
        // An app event can leave the pending map before EOF ends its invocation.
        self.state
            .end_commit(self.app_invocation_id, AuditOutcome::Cancelled);
    }
}

impl Broker {
    /// Opens private persistent state and creates the broker.
    ///
    /// # Errors
    /// Returns an error if the database cannot be admitted, initialized or read.
    pub fn new(config: BrokerConfig) -> Result<Self> {
        let store = Store::open(&config.database_path)?;
        Ok(Self {
            config,
            installed: None,
            activation: Arc::default(),
            cold_calls: Arc::new(tokio::sync::Semaphore::new(8)),
            require_user_review: Arc::new(std::sync::atomic::AtomicBool::new(
                store.interaction_policy()?,
            )),
            state: Arc::new(BrokerState {
                store,
                apps: tokio::sync::RwLock::new(BTreeMap::new()),
                invocations: Mutex::new(HashMap::new()),
                policy: Mutex::new(EphemeralPolicy::default()),
                pending_changed: tokio::sync::Notify::new(),
                commits: Mutex::new(CommitLedger::default()),
            }),
        })
    }

    /// Loads the installed application catalog and its activation policy.
    ///
    /// # Errors
    /// Returns an error if catalog roots, credentials or installed application records cannot be admitted.
    pub fn with_installed_apps(self, roots: Vec<PathBuf>) -> Result<Self> {
        self.with_installed_apps_and_flatpaks(roots, Vec::new())
    }

    /// [`Self::with_installed_apps`], also admitting apps deployed in these
    /// root-owned Flatpak installations
    /// ([`crate::installed::InstalledCatalog::with_flatpak_roots`]).
    ///
    /// # Errors
    /// Rejects unsafe roots or an unavailable credential directory.
    pub fn with_installed_apps_and_flatpaks(
        mut self,
        roots: Vec<PathBuf>,
        flatpak_roots: Vec<PathBuf>,
    ) -> Result<Self> {
        let credentials = crate::config::parent_directory(&self.config.database_path)?.join("apps");
        let mut catalog = crate::installed::InstalledCatalog::new(roots, credentials)?
            .with_flatpak_roots(flatpak_roots)?;
        catalog.refresh(&self.state.store)?;
        self.installed = Some(Arc::new(Installed {
            apps: Mutex::new(Arc::clone(&catalog.apps)),
            catalog: Mutex::new(catalog),
        }));
        Ok(self)
    }

    /// Owner configuration only; never taken from app declarations or agent arguments.
    #[must_use]
    pub fn allow_background_external_effects(self, allow: bool) -> Self {
        if allow {
            self.require_user_review
                .store(false, std::sync::atomic::Ordering::Relaxed);
        }
        self
    }

    async fn reconcile_installed(&self) {
        let Some(installed) = &self.installed else {
            return std::future::pending().await;
        };
        loop {
            let source = Arc::clone(installed);
            let watch =
                tokio::task::spawn_blocking(move || source.catalog.lock().ok()?.watch().ok())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|fd| {
                        tokio::io::unix::AsyncFd::with_interest(fd, tokio::io::Interest::READABLE)
                            .ok()
                    });
            let failed = self.refresh_installed().await.is_err();
            if failed {
                tracing::warn!("installed catalog unavailable");
            }
            if let Some(watch) = watch.filter(|_| !failed) {
                // A slow sweep retries skipped entries and covers lost events.
                // Drop the whole queue after a short burst of package writes.
                match tokio::time::timeout(Duration::from_secs(60), watch.readable()).await {
                    Err(_) => continue,
                    Ok(Ok(_)) => {
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        continue;
                    }
                    Ok(Err(_)) => {}
                }
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }

    async fn refresh_installed(&self) -> Result<(), BrokerError> {
        let Some(catalog) = &self.installed else {
            return Ok(());
        };
        // Run blocking catalog reloads off async workers and retain the last good snapshot on failure.
        let (installed, state) = (Arc::clone(catalog), Arc::clone(&self.state));
        let (changed, failed) = tokio::task::spawn_blocking(move || {
            let unavailable =
                || BrokerError::new("catalog_unavailable", "Installed catalog lock unavailable");
            let mut catalog = installed.catalog.lock().map_err(|_| unavailable())?;
            let result = match catalog.refresh(&state.store) {
                Ok(changed) => (changed, false),
                Err(_) => (Vec::new(), true),
            };
            // Publish under the reload lock so snapshots never go backwards.
            *installed.apps.lock().map_err(|_| unavailable())? = Arc::clone(&catalog.apps);
            Ok::<_, BrokerError>(result)
        })
        .await
        .map_err(|_| {
            BrokerError::new("catalog_unavailable", "Installed catalog refresh failed")
        })??;
        for id in changed {
            let app = self.state.apps.read().await.get(&id).cloned();
            if let Some(app) = app {
                let _ = app.disconnect.send(true);
                self.remove_app(&id, app.connection_id).await;
            }
            self.cancel_matching(|pending| pending.app_id == id);
            let mut policy = self.policy()?;
            policy.forget(|key| key.permission.app_id == id);
            policy.pending.retain(|_, request| request.app_id != id);
        }
        if failed {
            return Err(BrokerError::new(
                "catalog_unavailable",
                "Installed app catalog failed validation",
            ));
        }
        Ok(())
    }

    fn installed_apps(&self) -> Option<InstalledApps> {
        self.installed
            .as_ref()
            .and_then(|installed| installed.apps.lock().ok().map(|apps| apps.clone()))
    }

    async fn catalog_apps(&self) -> BTreeMap<String, RegisteredApp> {
        let mut apps = self.state.apps.read().await.clone();
        if let Some(installed) = self.installed_apps() {
            for (id, app) in installed.iter() {
                let (sender, _) = mpsc::channel(1);
                let (disconnect, _) = watch::channel(false);
                apps.entry(id.clone()).or_insert_with(|| RegisteredApp {
                    wire_version: PROTOCOL_VERSION,
                    connection_id: Uuid::nil(),
                    enrolled_name: app.registration.app.name.clone(),
                    secret_digest: app.secret_digest,
                    registration: Arc::clone(&app.registration),
                    validators: Arc::clone(&app.validators),
                    sender,
                    disconnect,
                });
            }
        }
        apps.retain(|id, _| {
            self.state
                .store
                .installed_app_enabled(id)
                .is_ok_and(|present| present != Some(false))
                && self
                    .state
                    .store
                    .credential(id, WireRole::App)
                    .is_ok_and(|credential| credential.is_some())
        });
        apps
    }

    fn review_policy(&self, descriptor: &FunctionDescriptor) -> Result<(), BrokerError> {
        if self
            .require_user_review
            .load(std::sync::atomic::Ordering::Relaxed)
            && descriptor.risk == crate::protocol::FunctionRisk::ExternalSideEffect
            && !descriptor
                .required_capabilities
                .iter()
                .any(|c| c == crate::installed::REVIEW_CAPABILITY)
        {
            return Err(BrokerError::new(
                "user_review_required",
                "Use the app's user-review capability; automatic external effects are disabled",
            ));
        }
        Ok(())
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keeps the complete credential, session and function binding explicit at the authorization boundary."
    )]
    async fn ensure_available(
        &self,
        invocation_id: Uuid,
        peer: &AuthenticatedPeer,
        session: Uuid,
        app_id: &str,
        function_id: &str,
        arguments: &Value,
        timeout_ms: u64,
        require_once: bool,
        expected_manifest: Option<&str>,
    ) -> Result<(), BrokerError> {
        if self.state.apps.read().await.contains_key(app_id) {
            return Ok(());
        }
        let apps = self.catalog_apps().await;
        let app = apps.get(app_id).ok_or_else(|| {
            BrokerError::new("app_unavailable", "The app is not installed or running")
        })?;
        if expected_manifest.is_some_and(|expected| agent::manifest_digest(app) != expected) {
            return Err(agent::manifest_changed());
        }
        let descriptor = function(app, function_id)?;
        self.review_policy(descriptor)?;
        validate_compiled(&app.validators[function_id].0, arguments, "arguments")?;
        let asks = match self.authorize(
            invocation_id,
            peer,
            session,
            app,
            descriptor,
            &arguments_digest(arguments),
            arguments_preview(arguments),
            false,
            require_once,
            None,
        ) {
            Ok(()) => false,
            // Only the running app can say what the person is about to be asked.
            Err(error) if error.code == subject::SUBJECT_REQUIRED => true,
            Err(error) => return Err(error),
        };
        let (limit, timed_out): (_, fn(&'static str) -> BrokerError) = if asks {
            (subject::PROMPT_LIMIT, |_| subject::try_again())
        } else {
            (Duration::from_secs(15), |message| {
                BrokerError::new("activation_timeout", message)
            })
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms).min(limit);
        let _admission = self
            .cold_calls
            .try_acquire()
            .map_err(|_| BrokerError::new("broker_busy", "Too many app activations pending"))?;
        let activation = Arc::clone(
            self.activation
                .lock()
                .expect("activation lock")
                .entry(app_id.to_owned())
                .or_default(),
        );
        let _activation = tokio::time::timeout_at(deadline, activation.lock())
            .await
            .map_err(|_| timed_out("App activation timed out"))?;
        self.refresh_installed().await?;
        if self.state.apps.read().await.contains_key(app_id) {
            return Ok(());
        }
        let unit = self
            .installed_apps()
            .and_then(|apps| apps.get(app_id).map(|app| app.unit.clone()))
            .ok_or_else(|| {
                BrokerError::new(
                    "app_unavailable",
                    "The app has no installed activation unit",
                )
            })?;
        let allowed = crate::background_policy::installed_agent_allowed(app_id).map_err(|_| {
            BrokerError::new(
                "background_policy_unavailable",
                "Background activation policy needs review",
            )
        })?;
        if !allowed {
            return Err(BrokerError::new(
                "background_activation_disabled",
                "Future agent activation is disabled for this app",
            ));
        }
        // User-manager activation gives the app its own sandbox instead of inheriting the broker's read-only home.
        let mut worker = tokio::process::Command::new("/usr/bin/systemctl")
            .args(["--user", "start", "--wait", "--", &unit])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| BrokerError::new("activation_failed", "User manager is unavailable"))?;
        let mut ended = None;
        while tokio::time::Instant::now() < deadline {
            self.require_active(peer)?;
            self.refresh_installed().await?;
            if self.state.apps.read().await.contains_key(app_id) {
                return Ok(());
            }
            if self
                .state
                .store
                .installed_app_enabled(app_id)
                .ok()
                .flatten()
                != Some(true)
            {
                return Err(BrokerError::new(
                    "app_unavailable",
                    "App was removed during activation",
                ));
            }
            if let Ok(Some(status)) = worker.try_wait() {
                // A window of the app may have taken over and still be connecting.
                let ended = ended.get_or_insert_with(tokio::time::Instant::now);
                if ended.elapsed() >= Duration::from_secs(2) {
                    return Err(if status.success() {
                        nothing_open(&app.registration.app.name)
                    } else {
                        BrokerError::new(
                            "activation_failed",
                            "The installed app unit could not start",
                        )
                    });
                }
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        Err(timed_out("App did not register before its deadline"))
    }

    /// Serves until SIGINT or SIGTERM.
    ///
    /// # Errors
    /// Returns an error if signal registration, socket ownership or broker startup fails.
    pub async fn run(&self) -> Result<()> {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        self.run_until(async {
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        })
        .await
    }

    /// Serves until shutdown completes, then cancels owned connections and removes its original socket.
    ///
    /// # Errors
    /// Returns an error if private-directory admission, instance locking, socket setup or policy persistence fails.
    pub async fn run_until(&self, shutdown: impl Future<Output = ()>) -> Result<()> {
        let parent = crate::config::parent_directory(&self.config.socket_path)?;
        crate::config::ensure_private_dir(parent)?;
        // Hold the lock through unlink and shutdown. Never remove the lock file:
        // replacing its inode would allow two daemons to hold different locks.
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(self.config.socket_path.with_extension("lock"))?;
        lock.try_lock().context("another broker owns this socket")?;
        remove_stale_socket(&self.config.socket_path).await?;
        let listener = UnixListener::bind(&self.config.socket_path)
            .with_context(|| format!("bind {}", self.config.socket_path.display()))?;
        std::fs::set_permissions(
            &self.config.socket_path,
            std::fs::Permissions::from_mode(0o600),
        )?;
        let socket_identity = std::fs::symlink_metadata(&self.config.socket_path)?;

        tokio::pin!(shutdown);
        let mut connections = JoinSet::new();
        let reconciliation = self.reconcile_installed();
        tokio::pin!(reconciliation);

        loop {
            tokio::select! {
                () = &mut reconciliation => unreachable!("reconciliation runs until shutdown"),
                () = &mut shutdown => {
                    break;
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                    // Back off on transient descriptor or memory exhaustion.
                    let (stream, _) = match accepted {
                        Ok(accepted) => accepted,
                        Err(error) => {
                            tracing::warn!(error = %error, "accept failed; backing off");
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let broker = self.clone();
                    connections.spawn(async move {
                        if let Err(error) = broker.handle_connection(stream).await {
                            tracing::warn!(error = %error, "broker connection closed");
                        }
                    });
                }
            }
        }
        connections.shutdown().await;
        self.state.apps.write().await.clear();
        self.state
            .invocations
            .lock()
            .map_err(|_| anyhow!("invocation state unavailable"))?
            .clear();
        *self
            .state
            .policy
            .lock()
            .map_err(|_| anyhow!("policy state unavailable"))? = EphemeralPolicy::default();
        self.state.pending_changed.notify_waiters();
        // Keep the listener alive to pin its inode while checking for a replacement path.
        if let Ok(current) = std::fs::symlink_metadata(&self.config.socket_path)
            && current.file_type().is_socket()
            && current.dev() == socket_identity.dev()
            && current.ino() == socket_identity.ino()
        {
            let _ = std::fs::remove_file(&self.config.socket_path);
        }
        drop(listener);
        Ok(())
    }

    async fn handle_connection(&self, mut stream: UnixStream) -> Result<()> {
        let peer_credentials = stream.peer_cred().context("read Unix peer credentials")?;
        let peer_uid = peer_credentials.uid();
        if peer_uid != Uid::effective().as_raw() {
            bail!("peer UID does not match daemon UID");
        }

        let nonce = random_hex(32);
        write_frame(
            &mut stream,
            &Challenge {
                version: PROTOCOL_VERSION,
                nonce: nonce.clone(),
            },
        )
        .await?;
        let authenticate: Authenticate =
            tokio::time::timeout(AUTH_TIMEOUT, read_frame(&mut stream))
                .await
                .context("authentication timed out")??;
        let (peer, broker_proof) = self
            .authenticate(&authenticate, &nonce, peer_uid)
            .context("authentication rejected")?;
        if peer.wire_version == 3 {
            write_frame(
                &mut stream,
                &AuthenticationAcceptedV3 {
                    status: AcceptedStatus::Accepted,
                    display_name: peer.display_name.clone(),
                    proof: broker_proof,
                    wire_version: 3,
                    capabilities: COMMIT_CAPABILITIES
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect(),
                },
            )
            .await?;
        } else {
            write_frame(
                &mut stream,
                &AuthenticationResult::Accepted {
                    display_name: peer.display_name.clone(),
                    proof: broker_proof,
                },
            )
            .await?;
        }

        match peer.role {
            WireRole::Agent => self.handle_agent(stream, peer).await,
            WireRole::App => self.handle_app(stream, peer).await,
            WireRole::Control => self.handle_control(stream, peer).await,
        }
    }

    fn authenticate(
        &self,
        authenticate: &Authenticate,
        nonce: &str,
        uid: u32,
    ) -> Result<(AuthenticatedPeer, String)> {
        if !matches!(authenticate.version, PROTOCOL_VERSION | 3) {
            bail!("unsupported protocol version");
        }
        validate_identifier(&authenticate.credential_id, "credential ID")?;
        if !valid_nonce(&authenticate.client_nonce) {
            bail!("invalid client nonce");
        }
        let credential = self
            .state
            .store
            .credential(&authenticate.credential_id, authenticate.role)?
            .context("credential is unknown or revoked")?;
        let context = ProofContext {
            server_nonce: nonce,
            client_nonce: &authenticate.client_nonce,
            role: authenticate.role,
            credential_id: &authenticate.credential_id,
            uid,
        };
        let valid = if authenticate.version == 3 {
            context.verify_v3(
                &credential.secret,
                "client",
                &COMMIT_CAPABILITIES,
                &authenticate.proof,
            )
        } else {
            context.verify(&credential.secret, "client", &authenticate.proof)
        };
        if !valid {
            bail!("credential proof is invalid");
        }
        let broker_proof = if authenticate.version == 3 {
            context.proof_v3(&credential.secret, "broker", &COMMIT_CAPABILITIES)
        } else {
            context.proof(&credential.secret, "broker")
        };
        Ok((
            AuthenticatedPeer {
                credential_id: credential.id,
                display_name: credential.display_name,
                role: authenticate.role,
                secret_digest: Sha256::digest(&credential.secret).into(),
                wire_version: authenticate.version,
            },
            broker_proof,
        ))
    }
}

fn function<'a>(
    app: &'a RegisteredApp,
    function_id: &str,
) -> Result<&'a FunctionDescriptor, BrokerError> {
    app.registration
        .functions
        .iter()
        .find(|function| function.id == function_id)
        .ok_or_else(|| {
            BrokerError::new(
                "function_not_found",
                "The requested function is not registered by this app",
            )
        })
}

fn normalized_limit(limit: u16) -> usize {
    usize::from(limit.clamp(1, MAX_PAGE_SIZE))
}

fn require_scope(pending: &PendingConsent, scope: ConsentScope) -> Result<(), BrokerError> {
    if pending.allowed_consent.contains(&scope) {
        Ok(())
    } else {
        Err(BrokerError::new(
            "consent_scope_forbidden",
            "The app function does not permit that consent scope",
        ))
    }
}

fn safe_code(code: &str) -> String {
    if code.is_empty()
        || code.len() > 64
        || !code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        "app_error".to_owned()
    } else {
        code.to_owned()
    }
}

fn bounded_message(message: &str) -> String {
    message.chars().take(512).collect()
}

/// An app whose tools need an open document ends its worker at once.
fn nothing_open(app: &str) -> BrokerError {
    BrokerError::new(
        "nothing_open",
        format!(
            "No document is open in {app}, and its tools work only on an open one. Nothing was done. The file tools can change a file on disk."
        ),
    )
}

async fn remove_stale_socket(path: &std::path::Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            match tokio::time::timeout(AUTH_TIMEOUT, UnixStream::connect(path))
                .await
                .context("existing socket is not responding")?
            {
                Ok(_) => bail!("another broker is listening on this socket"),
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {}
                Err(error) => return Err(error.into()),
            }
            std::fs::remove_file(path)?;
            Ok(())
        }
        Ok(_) => bail!("refusing to replace non-socket path {}", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests;

mod validation;
#[cfg(test)]
use validation::compile_schema;
use validation::validate_compiled;
pub(crate) use validation::validate_identifier;
use validation::validate_operation;
pub(crate) use validation::validate_registration;

mod registration;
