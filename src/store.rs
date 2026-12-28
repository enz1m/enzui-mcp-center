//! Private credential, permission and audit persistence.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::commit_reports::{CommitIdentity, CommitRecord, MAX_COMMIT_PAGE_SIZE};
use crate::config::ensure_private_dir;
use crate::protocol::{
    AppGrant, AuditOutcome, AuditRecord, CREDENTIAL_VERSION, CredentialFile, CredentialKind,
    CredentialSummary, MAX_AUDIT_PAGE_SIZE, PermissionRecord, WireRole,
};

const AUDIT_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const MAX_AUDIT_ROWS: u64 = 10_000;

fn prune_commit_reports(connection: &Connection, now: u64) -> Result<()> {
    connection.execute(
        "DELETE FROM commit_reports WHERE reported_unix_ms < ?1",
        [now.saturating_sub(AUDIT_RETENTION_MS)],
    )?;
    connection.execute(
        "DELETE FROM commit_reports WHERE id <= (SELECT MAX(id) - ?1 FROM commit_reports)",
        [MAX_AUDIT_ROWS],
    )?;
    Ok(())
}

#[derive(Clone)]
/// An admitted active credential with decoded secret material.
/// Serialized access to private broker credentials, policy and history.
pub struct StoredCredential {
    /// Stable enrolled identity used for authorization.
    pub id: String,
    /// User-visible label; it does not establish authorization.
    pub display_name: String,
    /// Decoded HMAC key; must never enter logs or protocol responses.
    pub secret: Vec<u8>,
    /// Role admitted when the credential was enrolled.
    pub kind: CredentialKind,
}

/// One advertised function as consent decisions depend on it.
pub struct Contract {
    /// Function identity within its app.
    pub function_id: String,
    /// SHA-256 of the complete descriptor.
    pub digest: String,
    /// The smallest app-wide grant that covers it, if any may.
    pub required: Option<AppGrant>,
}

// `*` cannot occur in a function ID, so exact lookups never match these rows.
const fn grant_key(grant: AppGrant) -> &'static str {
    match grant {
        AppGrant::Look => "*look",
        AppGrant::Change => "*change",
        AppGrant::Everything => "*everything",
    }
}

/// Reads the stored key of an app-wide grant.
pub(crate) fn grant_from_key(key: &str) -> Option<AppGrant> {
    [AppGrant::Look, AppGrant::Change, AppGrant::Everything]
        .into_iter()
        .find(|grant| grant_key(*grant) == key)
}

const fn required_rank(required: Option<AppGrant>) -> u8 {
    match required {
        Some(AppGrant::Look) => 1,
        Some(AppGrant::Change) => 2,
        Some(AppGrant::Everything) => 3,
        None => 4,
    }
}

/// Serialized access to private broker credentials, policy and history.
pub struct Store {
    connection: Mutex<Connection>,
}

impl Store {
    /// Admits and opens a private SQLite database, initializing its schema.
    ///
    /// # Errors
    /// Rejects unsafe ownership or file metadata, unsupported database state and I/O or SQLite failures.
    pub fn open(path: &Path) -> Result<Self> {
        let parent = crate::config::parent_directory(path)?;
        ensure_private_dir(parent)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path)?;
        validate_private_file(&file.metadata()?)?;
        let connection =
            Connection::open(path).with_context(|| format!("open database {}", path.display()))?;
        connection.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             PRAGMA secure_delete=ON;
             PRAGMA temp_store=MEMORY;
             PRAGMA trusted_schema=OFF;
             PRAGMA journal_size_limit=8388608;
             PRAGMA wal_autocheckpoint=256;
             CREATE TABLE IF NOT EXISTS credentials (
                 id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 display_name TEXT NOT NULL,
                 secret BLOB NOT NULL,
                 revoked INTEGER NOT NULL DEFAULT 0,
                 created_unix_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS permissions (
                 agent_id TEXT NOT NULL,
                 app_id TEXT NOT NULL,
                 function_id TEXT NOT NULL,
                 allowed INTEGER NOT NULL,
                 updated_unix_ms INTEGER NOT NULL,
                 PRIMARY KEY (agent_id, app_id, function_id)
             );
              CREATE TABLE IF NOT EXISTS function_contracts (
                  app_id TEXT NOT NULL,
                  function_id TEXT NOT NULL,
                  digest TEXT NOT NULL,
                  PRIMARY KEY (app_id, function_id)
              );
              CREATE TABLE IF NOT EXISTS function_requirements (
                  app_id TEXT NOT NULL,
                  function_id TEXT NOT NULL,
                  required INTEGER NOT NULL,
                  PRIMARY KEY (app_id, function_id)
              );
              CREATE TABLE IF NOT EXISTS grant_exceptions (
                  agent_id TEXT NOT NULL,
                  app_id TEXT NOT NULL,
                  function_id TEXT NOT NULL,
                  PRIMARY KEY (agent_id, app_id, function_id)
              );
              CREATE TABLE IF NOT EXISTS broker_settings (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
              CREATE TABLE IF NOT EXISTS installed_apps (
                  id TEXT PRIMARY KEY, present INTEGER NOT NULL
              );
              CREATE TABLE IF NOT EXISTS audit (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 request_id TEXT,
                 created_unix_ms INTEGER NOT NULL,
                 agent_id TEXT NOT NULL,
                 app_id TEXT NOT NULL,
                 function_id TEXT NOT NULL,
                 outcome TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS audit_created_idx ON audit(created_unix_ms);
             CREATE TABLE IF NOT EXISTS commit_reports (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 invocation_id TEXT NOT NULL UNIQUE,
                 request_id TEXT NOT NULL,
                 agent_id TEXT NOT NULL,
                 app_id TEXT NOT NULL,
                 function_id TEXT NOT NULL,
                 session_id TEXT NOT NULL,
                 reported_unix_ms INTEGER NOT NULL,
                 terminal_outcome TEXT
             );
             CREATE INDEX IF NOT EXISTS commit_reports_agent_idx ON commit_reports(agent_id,id);
             CREATE INDEX IF NOT EXISTS commit_reports_time_idx ON commit_reports(reported_unix_ms);",
        )?;
        let has_request_id = connection
            .prepare("PRAGMA table_info(audit)")?
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .iter()
            .any(|column| column == "request_id");
        if !has_request_id {
            connection.execute("ALTER TABLE audit ADD COLUMN request_id TEXT", [])?;
        }
        connection.execute(
            "CREATE INDEX IF NOT EXISTS audit_request_idx ON audit(request_id)",
            [],
        )?;
        let retention_cutoff = now_unix_ms().saturating_sub(AUDIT_RETENTION_MS);
        connection.execute(
            "DELETE FROM audit WHERE created_unix_ms < ?1",
            [retention_cutoff],
        )?;
        connection.execute(
            "DELETE FROM audit WHERE id NOT IN (SELECT id FROM audit ORDER BY id DESC LIMIT ?1)",
            [MAX_AUDIT_ROWS],
        )?;
        prune_commit_reports(&connection, now_unix_ms())?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("set database permissions on {}", path.display()))?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    /// Reads whether external effects require explicit user review.
    ///
    /// # Errors
    /// Returns an error if the database is unavailable or its setting cannot be read.
    pub fn interaction_policy(&self) -> Result<bool> {
        Ok(self
            .lock()?
            .query_row(
                "SELECT value FROM broker_settings WHERE key='require_user_review'",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(true))
    }

    /// Persists the requirement for user review of external effects.
    ///
    /// # Errors
    /// Returns an error if the database cannot commit the setting.
    pub fn set_interaction_policy(&self, require_user_review: bool) -> Result<()> {
        self.lock()?.execute("INSERT INTO broker_settings(key,value) VALUES('require_user_review',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [require_user_review])?;
        Ok(())
    }

    /// Reads a stored installed-app override, preserving absence.
    ///
    /// # Errors
    /// Returns an error if the database cannot read the override.
    pub fn installed_app_enabled(&self, id: &str) -> Result<Option<bool>> {
        self.lock()?
            .query_row(
                "SELECT present FROM installed_apps WHERE id=?1",
                [id],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    /// `prune`: the catalog was read completely, so apps marked absent really
    /// are uninstalled and their stored grants may go.
    /// # Errors
    /// Returns an error if the catalog transaction cannot be committed.
    pub fn sync_installed_apps(&self, ids: &[String], prune: bool) -> Result<()> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        transaction.execute("UPDATE installed_apps SET present=0", [])?;
        for id in ids {
            transaction.execute("INSERT INTO installed_apps(id,present) VALUES(?1,1) ON CONFLICT(id) DO UPDATE SET present=1", [id])?;
        }
        if prune {
            transaction.execute("DELETE FROM permissions WHERE allowed=1 AND app_id IN (SELECT id FROM installed_apps WHERE present=0)", [])?;
            for table in [
                "function_contracts",
                "function_requirements",
                "grant_exceptions",
            ] {
                transaction.execute(&format!("DELETE FROM {table} WHERE app_id IN (SELECT id FROM installed_apps WHERE present=0)"), [])?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Enrolls a credential without accepting an invalid identity or secret.
    ///
    /// # Errors
    /// Rejects invalid credential fields and database failures.
    pub fn enroll(&self, credential: &CredentialFile) -> Result<()> {
        if !self.write_enrollment(credential, true)? {
            bail!("an active credential already uses this ID");
        }
        Ok(())
    }

    /// Checks for an enrollment record, including revoked records, without initializing the store.
    ///
    /// # Errors
    /// Rejects unsafe database metadata and propagates SQLite read failures.
    pub fn has_enrollment(path: &Path, id: &str) -> Result<bool> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        validate_private_file(&file.metadata()?)?;
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let initialized = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='credentials')",
            [],
            |row| row.get::<_, bool>(0),
        )?;
        Ok(initialized
            && connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM credentials WHERE id=?1)",
                [id],
                |row| row.get(0),
            )?)
    }

    /// Enrolls a previously unseen identity, preserving active and revoked records.
    ///
    /// # Errors
    /// Rejects invalid credentials and database failures.
    pub fn enroll_if_new(&self, credential: &CredentialFile) -> Result<bool> {
        self.write_enrollment(credential, false)
    }

    fn write_enrollment(
        &self,
        credential: &CredentialFile,
        allow_reenrollment: bool,
    ) -> Result<bool> {
        validate_credential(credential)?;
        let secret = credential
            .secret_bytes()
            .context("credential secret is not valid hex")?;
        let connection = self.lock()?;
        let count: usize =
            connection.query_row("SELECT COUNT(*) FROM credentials", [], |row| row.get(0))?;
        let exists: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM credentials WHERE id=?1)",
            [&credential.id],
            |row| row.get(0),
        )?;
        if count >= 1024 && !exists {
            bail!("credential limit reached");
        }
        let changed = connection.execute(
            "INSERT INTO credentials(id, kind, display_name, secret, revoked, created_unix_ms)
             VALUES (?1, ?2, ?3, ?4, 0, ?5)
             ON CONFLICT(id) DO UPDATE SET secret=excluded.secret, display_name=excluded.display_name,
                 revoked=0, created_unix_ms=excluded.created_unix_ms
             WHERE ?6 AND credentials.revoked=1 AND credentials.kind=excluded.kind",
            params![
                credential.id,
                kind_name(credential.kind),
                credential.display_name,
                secret,
                now_unix_ms(),
                allow_reenrollment
            ],
        )?;
        Ok(changed != 0)
    }

    /// Loads an active credential admitted for the requested connection role.
    ///
    /// # Errors
    /// Rejects database failures and malformed stored credential material.
    pub fn credential(&self, id: &str, role: WireRole) -> Result<Option<StoredCredential>> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT id, display_name, secret, kind FROM credentials
                 WHERE id = ?1 AND kind = ?2 AND revoked = 0",
                params![id, kind_name(role.credential_kind())],
                |row| {
                    let kind: String = row.get(3)?;
                    Ok(StoredCredential {
                        id: row.get(0)?,
                        display_name: row.get(1)?,
                        secret: row.get(2)?,
                        kind: parse_kind(&kind).map_err(|error| {
                            rusqlite::Error::FromSqlConversionFailure(
                                3,
                                rusqlite::types::Type::Text,
                                error.into(),
                            )
                        })?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// Reads the persisted permission for the exact agent, app and function.
    ///
    /// # Errors
    /// Returns an error if the database cannot read policy.
    pub fn persistent_permission(
        &self,
        agent_id: &str,
        app_id: &str,
        function_id: &str,
    ) -> Result<Option<bool>> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT allowed FROM permissions
                 WHERE agent_id = ?1 AND app_id = ?2 AND function_id = ?3",
                params![agent_id, app_id, function_id],
                |row| row.get::<_, bool>(0),
            )
            .optional()
            .map_err(Into::into)
    }

    /// Persists a permission for the exact agent, app and function.
    ///
    /// # Errors
    /// Returns an error if the database cannot commit policy.
    pub fn set_permission(
        &self,
        agent_id: &str,
        app_id: &str,
        function_id: &str,
        allowed: bool,
    ) -> Result<()> {
        let connection = self.lock()?;
        let count: usize =
            connection.query_row("SELECT COUNT(*) FROM permissions", [], |row| row.get(0))?;
        let exists: bool = connection.query_row("SELECT EXISTS(SELECT 1 FROM permissions WHERE agent_id=?1 AND app_id=?2 AND function_id=?3)", params![agent_id, app_id, function_id], |row| row.get(0))?;
        if count >= 1024 && !exists {
            bail!("permission limit reached");
        }
        connection.execute(
            "INSERT INTO permissions(agent_id, app_id, function_id, allowed, updated_unix_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(agent_id, app_id, function_id) DO UPDATE SET
                 allowed = excluded.allowed,
                 updated_unix_ms = excluded.updated_unix_ms",
            params![agent_id, app_id, function_id, allowed, now_unix_ms()],
        )?;
        Ok(())
    }

    /// Revokes the exact persisted agent, app and function permission.
    ///
    /// # Errors
    /// Returns an error if the database cannot commit revocation.
    pub fn revoke_permission(
        &self,
        agent_id: &str,
        app_id: &str,
        function_id: &str,
    ) -> Result<bool> {
        let connection = self.lock()?;
        let changed = connection.execute(
            "DELETE FROM permissions
             WHERE agent_id = ?1 AND app_id = ?2 AND function_id = ?3",
            params![agent_id, app_id, function_id],
        )?;
        Ok(changed > 0)
    }

    /// Reads the agent's grant for the app, and whether the function was added
    /// or relaxed after the person gave it.
    ///
    /// # Errors
    /// Returns an error if the database cannot read policy.
    pub fn app_grant(
        &self,
        agent_id: &str,
        app_id: &str,
        function_id: &str,
    ) -> Result<Option<(AppGrant, bool)>> {
        let connection = self.lock()?;
        let key = connection
            .query_row(
                "SELECT function_id FROM permissions
                 WHERE agent_id=?1 AND app_id=?2 AND allowed=1 AND substr(function_id,1,1)='*'",
                params![agent_id, app_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        let Some(grant) = key.as_deref().and_then(grant_from_key) else {
            return Ok(None);
        };
        let excepted = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM grant_exceptions WHERE agent_id=?1 AND app_id=?2 AND function_id=?3)",
            params![agent_id, app_id, function_id],
            |row| row.get(0),
        )?;
        Ok(Some((grant, excepted)))
    }

    /// Replaces the agent's grant for the app. The new grant covers every
    /// function the app advertises now.
    ///
    /// # Errors
    /// Returns an error if the database cannot commit policy.
    pub fn set_app_grant(
        &self,
        agent_id: &str,
        app_id: &str,
        grant: Option<AppGrant>,
    ) -> Result<()> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "DELETE FROM permissions WHERE agent_id=?1 AND app_id=?2 AND substr(function_id,1,1)='*'",
            params![agent_id, app_id],
        )?;
        transaction.execute(
            "DELETE FROM grant_exceptions WHERE agent_id=?1 AND app_id=?2",
            params![agent_id, app_id],
        )?;
        if let Some(grant) = grant {
            let count: usize =
                transaction.query_row("SELECT COUNT(*) FROM permissions", [], |row| row.get(0))?;
            if count >= 1024 {
                bail!("permission limit reached");
            }
            transaction.execute(
                "INSERT INTO permissions(agent_id, app_id, function_id, allowed, updated_unix_ms)
                 VALUES (?1, ?2, ?3, 1, ?4)",
                params![agent_id, app_id, grant_key(grant), now_unix_ms()],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Lists enrolled credential summaries without secret material.
    ///
    /// # Errors
    /// Returns an error for database or stored-record decoding failures.
    pub fn list_credentials(&self) -> Result<Vec<CredentialSummary>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, display_name, kind, revoked, created_unix_ms FROM credentials
             ORDER BY kind, id",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, bool>(3)?,
                    row.get::<_, u64>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter()
            .map(|(id, display_name, kind, revoked, created_unix_ms)| {
                Ok(CredentialSummary {
                    id,
                    display_name,
                    kind: parse_kind(&kind)?,
                    revoked,
                    created_unix_ms,
                })
            })
            .collect()
    }

    /// Lists persisted permission records.
    ///
    /// # Errors
    /// Returns an error for database or stored-record decoding failures.
    pub fn list_permissions(&self) -> Result<Vec<PermissionRecord>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT p.agent_id, agent.display_name, p.app_id, app.display_name,
                    p.function_id, p.allowed, p.updated_unix_ms
             FROM permissions p
             LEFT JOIN credentials agent ON agent.id=p.agent_id AND agent.kind='agent'
             LEFT JOIN credentials app ON app.id=p.app_id AND app.kind='app'
             ORDER BY p.agent_id, p.app_id, p.function_id",
        )?;
        let records = statement
            .query_map([], |row| {
                let function_id: String = row.get(4)?;
                let app_id: String = row.get(2)?;
                let app_grant = grant_from_key(&function_id);
                Ok(PermissionRecord {
                    available_grants: app_grant
                        .map(|_| crate::broker::available_grants(&app_id))
                        .unwrap_or_default(),
                    app_grant,
                    agent_id: row.get(0)?,
                    agent_name: row.get(1)?,
                    app_id,
                    app_name: row.get(3)?,
                    function_id,
                    allowed: row.get(5)?,
                    updated_unix_ms: row.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(records)
    }

    /// Persist a digest, never the schema. Changed contracts invalidate allows,
    /// including old databases with no digest, while keeping restrictive denies.
    /// App-wide grants survive, but do not cover functions that are new or now
    /// need a smaller grant than before.
    /// # Errors
    /// Returns an error if observing the advertised contracts or invalidating changed permissions fails.
    pub fn observe_contracts(&self, app_id: &str, contracts: &[Contract]) -> Result<()> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        let old = transaction
            .prepare("SELECT function_id,digest FROM function_contracts WHERE app_id=?1")?
            .query_map([app_id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<std::collections::BTreeMap<_, _>>>()?;
        let known = transaction
            .prepare("SELECT function_id,required FROM function_requirements WHERE app_id=?1")?
            .query_map([app_id], |row| Ok((row.get::<_, String>(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<std::collections::BTreeMap<String, u8>>>()?;
        for contract in contracts {
            let required = required_rank(contract.required);
            let previous = known.get(&contract.function_id);
            if previous == Some(&required) {
                continue;
            }
            if previous.is_none_or(|previous| required < *previous) {
                transaction.execute(
                    "INSERT OR IGNORE INTO grant_exceptions(agent_id,app_id,function_id)
                     SELECT agent_id,app_id,?2 FROM permissions
                     WHERE app_id=?1 AND allowed=1 AND substr(function_id,1,1)='*'",
                    params![app_id, contract.function_id],
                )?;
            }
            transaction.execute(
                "INSERT INTO function_requirements(app_id,function_id,required) VALUES(?1,?2,?3)
                 ON CONFLICT(app_id,function_id) DO UPDATE SET required=excluded.required",
                params![app_id, contract.function_id, required],
            )?;
        }
        for function_id in known
            .keys()
            .filter(|id| !contracts.iter().any(|c| c.function_id == **id))
        {
            transaction.execute(
                "DELETE FROM function_requirements WHERE app_id=?1 AND function_id=?2",
                params![app_id, function_id],
            )?;
        }
        for Contract {
            function_id,
            digest,
            ..
        } in contracts
        {
            if old.get(function_id) != Some(digest) {
                transaction.execute(
                    "DELETE FROM permissions WHERE app_id=?1 AND (function_id=?2 OR substr(function_id,1,length(?2)+1)=?2||'#') AND allowed=1",
                    params![app_id, function_id],
                )?;
                transaction.execute("INSERT INTO function_contracts(app_id,function_id,digest) VALUES(?1,?2,?3) ON CONFLICT(app_id,function_id) DO UPDATE SET digest=excluded.digest", params![app_id, function_id, digest])?;
            }
        }
        for function_id in old
            .keys()
            .filter(|id| !contracts.iter().any(|c| c.function_id == **id))
        {
            transaction.execute(
                "DELETE FROM function_contracts WHERE app_id=?1 AND function_id=?2",
                params![app_id, function_id],
            )?;
            transaction.execute(
                "DELETE FROM permissions WHERE app_id=?1 AND (function_id=?2 OR substr(function_id,1,length(?2)+1)=?2||'#') AND allowed=1",
                params![app_id, function_id],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Revokes an app or agent credential and its associated permissions.
    ///
    /// # Errors
    /// Rejects attempts to revoke control credentials and database transaction failures.
    pub fn revoke_credential(&self, id: &str) -> Result<bool> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        let count = transaction.execute(
            "UPDATE credentials SET revoked=1 WHERE id=?1 AND kind != 'control'",
            [id],
        )?;
        if count > 0 {
            transaction.execute(
                "DELETE FROM permissions WHERE agent_id=?1 OR app_id=?1",
                [id],
            )?;
            transaction.execute(
                "DELETE FROM grant_exceptions WHERE agent_id=?1 OR app_id=?1",
                [id],
            )?;
        }
        transaction.commit()?;
        Ok(count > 0)
    }

    /// `true` means a new durable row, `false` an identical durable duplicate.
    /// # Errors
    /// Returns an error if the retained report cannot be committed to the database.
    pub fn persist_commit_report(
        &self,
        identity: &CommitIdentity,
        outcome: Option<AuditOutcome>,
    ) -> Result<bool> {
        let mut connection = self.lock()?;
        let tx = connection.transaction()?;
        let changed = tx.execute(
            "INSERT INTO commit_reports(invocation_id,request_id,agent_id,app_id,function_id,session_id,reported_unix_ms,terminal_outcome)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(invocation_id) DO NOTHING",
            params![identity.invocation_id.to_string(), identity.request_id.to_string(), identity.agent_id,
                identity.app_id, identity.function_id, identity.session_id.to_string(), now_unix_ms(), outcome.map(AuditOutcome::as_str)],
        )?;
        if changed == 0 {
            let same: bool = tx.query_row(
                "SELECT request_id=?2 AND agent_id=?3 AND app_id=?4 AND function_id=?5 AND session_id=?6
                 FROM commit_reports WHERE invocation_id=?1",
                params![identity.invocation_id.to_string(), identity.request_id.to_string(), identity.agent_id,
                    identity.app_id, identity.function_id, identity.session_id.to_string()],
                |row| row.get(0),
            )?;
            if !same {
                bail!("commit report identity collision");
            }
        }
        if let Some(outcome) = outcome {
            tx.execute(
                "UPDATE commit_reports SET terminal_outcome=?2 WHERE invocation_id=?1 AND terminal_outcome IS NULL",
                params![identity.invocation_id.to_string(), outcome.as_str()],
            )?;
        }
        prune_commit_reports(&tx, now_unix_ms())?;
        tx.commit()?;
        Ok(changed != 0)
    }

    /// The first terminal result is preserved. A report cannot replace it.
    /// # Errors
    /// Returns an error if the terminal outcome cannot be persisted.
    pub fn end_commit_report(
        &self,
        invocation_id: uuid::Uuid,
        outcome: AuditOutcome,
    ) -> Result<()> {
        self.lock()?.execute(
            "UPDATE commit_reports SET terminal_outcome=?2 WHERE invocation_id=?1 AND terminal_outcome IS NULL",
            params![invocation_id.to_string(), outcome.as_str()],
        )?;
        Ok(())
    }

    /// Scope must come from authentication, never from an agent-provided ID.
    /// `None` is reserved for the authenticated owner-control connection.
    /// # Errors
    /// Rejects invalid pagination and database or stored-report decoding failures.
    pub fn list_commit_reports(
        &self,
        agent_id: Option<&str>,
        cursor: Option<u64>,
        limit: u16,
    ) -> Result<(Vec<CommitRecord>, Option<u64>)> {
        if !(1..=MAX_COMMIT_PAGE_SIZE).contains(&limit)
            || cursor.is_some_and(|v| v > i64::MAX as u64)
        {
            bail!("invalid commit report page");
        }
        let mut connection = self.lock()?;
        let tx = connection.transaction()?;
        prune_commit_reports(&tx, now_unix_ms())?;
        let rows = {
            let mut statement = tx.prepare(
                "SELECT id,invocation_id,request_id,agent_id,app_id,function_id,session_id,reported_unix_ms,terminal_outcome
                 FROM commit_reports WHERE (?1 IS NULL OR agent_id=?1) AND (?2 IS NULL OR id<?2)
                 ORDER BY id DESC LIMIT ?3",
            )?;
            statement
                .query_map(params![agent_id, cursor, u32::from(limit) + 1], |row| {
                    Ok((
                        row.get::<_, u64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, u64>(7)?,
                        row.get::<_, Option<String>>(8)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        tx.commit()?;
        let has_more = rows.len() > usize::from(limit);
        let mut records = Vec::with_capacity(usize::from(limit));
        for (id, invocation, request, agent, app, function, session, reported, outcome) in
            rows.into_iter().take(usize::from(limit))
        {
            records.push(CommitRecord {
                id,
                identity: CommitIdentity {
                    invocation_id: invocation
                        .parse()
                        .context("invalid stored commit invocation")?,
                    request_id: request.parse().context("invalid stored commit request")?,
                    agent_id: agent,
                    app_id: app,
                    function_id: function,
                    session_id: session.parse().context("invalid stored commit session")?,
                },
                reported_unix_ms: reported,
                terminal_outcome: outcome
                    .map(|value| {
                        value
                            .parse()
                            .map_err(|()| anyhow!("invalid stored commit outcome"))
                    })
                    .transpose()?,
            });
        }
        let next = if has_more {
            records.last().map(|record| record.id)
        } else {
            None
        };
        Ok((records, next))
    }

    /// Persists an invocation outcome with bounded history retention.
    ///
    /// # Errors
    /// Returns an error if history pruning or the audit insert fails.
    pub fn audit(
        &self,
        request_id: uuid::Uuid,
        agent_id: &str,
        app_id: &str,
        function_id: &str,
        outcome: AuditOutcome,
    ) {
        if let Ok(connection) = self.lock() {
            let _ = connection.execute(
                "INSERT INTO audit(request_id, created_unix_ms, agent_id, app_id, function_id, outcome)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    request_id.to_string(),
                    now_unix_ms(),
                    agent_id,
                    app_id,
                    function_id,
                    outcome.as_str()
                ],
            );
            let _ = connection.execute(
                "DELETE FROM audit
                 WHERE id <= (SELECT MAX(id) - ?1 FROM audit) OR created_unix_ms < ?2",
                params![
                    MAX_AUDIT_ROWS,
                    now_unix_ms().saturating_sub(AUDIT_RETENTION_MS)
                ],
            );
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keeps the complete credential, session and function binding explicit at the authorization boundary."
    )]
    /// Returns a bounded audit page scoped to the optional agent identity.
    ///
    /// # Errors
    /// Rejects invalid pagination and database or stored-record decoding failures.
    pub fn list_audit(
        &self,
        cursor: Option<u64>,
        limit: u16,
        agent_id: Option<&str>,
        app_id: Option<&str>,
        function_id: Option<&str>,
        outcome: Option<AuditOutcome>,
    ) -> Result<(Vec<AuditRecord>, Option<u64>)> {
        if limit == 0 || limit > MAX_AUDIT_PAGE_SIZE {
            bail!("invalid audit page limit");
        }
        let cursor = cursor.map(i64::try_from).transpose()?;
        let outcome = outcome.map(AuditOutcome::as_str);
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT a.id, a.request_id, a.created_unix_ms,
                    a.agent_id, agent.display_name, a.app_id, app.display_name,
                    a.function_id, a.outcome
             FROM audit a
             LEFT JOIN credentials agent ON agent.id=a.agent_id AND agent.kind='agent'
             LEFT JOIN credentials app ON app.id=a.app_id AND app.kind='app'
             WHERE (?1 IS NULL OR a.id < ?1)
               AND (?2 IS NULL OR a.agent_id = ?2)
               AND (?3 IS NULL OR a.app_id = ?3)
               AND (?4 IS NULL OR a.function_id = ?4)
               AND (?5 IS NULL OR a.outcome = ?5)
             ORDER BY a.id DESC
             LIMIT ?6",
        )?;
        let rows = statement
            .query_map(
                params![
                    cursor,
                    agent_id,
                    app_id,
                    function_id,
                    outcome,
                    u32::from(limit) + 1
                ],
                |row| {
                    Ok((
                        row.get::<_, u64>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, u64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, Option<String>>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut records = rows
            .into_iter()
            .map(
                |(
                    id,
                    request_id,
                    created_unix_ms,
                    agent_id,
                    agent_name,
                    app_id,
                    app_name,
                    function_id,
                    outcome,
                )| {
                    Ok(AuditRecord {
                        id,
                        request_id: request_id
                            .map(|value| value.parse())
                            .transpose()
                            .context("invalid stored audit request ID")?,
                        created_unix_ms,
                        agent_id,
                        agent_name,
                        app_id,
                        app_name,
                        function_id,
                        outcome: outcome
                            .parse()
                            .map_err(|()| anyhow!("invalid stored audit outcome"))?,
                    })
                },
            )
            .collect::<Result<Vec<_>>>()?;
        let next_cursor =
            (records.len() > usize::from(limit)).then(|| records[usize::from(limit) - 1].id);
        records.truncate(usize::from(limit));
        Ok((records, next_cursor))
    }

    /// Deletes audit records, optionally restricted by an exclusive timestamp.
    ///
    /// # Errors
    /// Returns an error if the database cannot commit the deletion.
    pub fn clear_audit(&self, before_unix_ms: Option<u64>) -> Result<u64> {
        let connection = self.lock()?;
        let deleted = match before_unix_ms {
            Some(cutoff) => connection.execute(
                "DELETE FROM audit WHERE created_unix_ms < ?1",
                [i64::try_from(cutoff)?],
            )?,
            None => connection.execute("DELETE FROM audit", [])?,
        };
        Ok(deleted as u64)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.connection
            .lock()
            .map_err(|_| anyhow!("database lock is poisoned"))
    }
}

/// Publishes a private credential file without following its destination symlink.
///
/// # Errors
/// Rejects unsafe parents, credential serialization and file publication failures.
pub fn write_credential(path: &Path, credential: &CredentialFile) -> Result<()> {
    validate_credential(credential)?;
    let parent = crate::config::parent_directory(path)?;
    ensure_private_dir(parent)?;
    let data = serde_json::to_vec_pretty(credential)?;
    // Publish a complete credential by linking it into place without replacing an existing file.
    let temporary = parent.join(format!(
        "{}{}.tmp",
        temporary_prefix(path),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&temporary);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&temporary)
        .with_context(|| format!("create credential {}", path.display()))?;
    let written = file.write_all(&data).and_then(|()| file.sync_all());
    let linked = written.and_then(|()| std::fs::hard_link(&temporary, path));
    let _ = std::fs::remove_file(&temporary);
    linked.with_context(|| format!("create credential {}", path.display()))?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn temporary_prefix(path: &Path) -> String {
    format!(
        ".{}.",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("credential")
    )
}

/// A writer that died between linking its temporary file and unlinking it left
/// the credential with two links, which the one-link check would refuse forever.
/// Remove only `write_credential` temporaries that are links to this very inode.
fn remove_leftover_credential_links(path: &Path, metadata: &std::fs::Metadata) -> Result<()> {
    let parent = crate::config::parent_directory(path)?;
    let prefix = temporary_prefix(path);
    for entry in std::fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|name| name.strip_prefix(prefix.as_str()))
            .and_then(|rest| rest.strip_suffix(".tmp"))
        else {
            continue;
        };
        if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let candidate = std::fs::symlink_metadata(entry.path())?;
        if candidate.is_file()
            && candidate.dev() == metadata.dev()
            && candidate.ino() == metadata.ino()
        {
            std::fs::remove_file(entry.path())?;
        }
    }
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Reads a bounded private credential and validates its expected role.
///
/// # Errors
/// Rejects unsafe metadata, oversized or malformed data, invalid fields and a mismatched role.
pub fn read_credential(path: &Path, expected: CredentialKind) -> Result<CredentialFile> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open credential {}", path.display()))?;
    let mut metadata = file.metadata()?;
    if metadata.is_file() && metadata.nlink() > 1 {
        // On failure the one-link check below still refuses the file.
        let _ = remove_leftover_credential_links(path, &metadata);
        metadata = file.metadata()?;
    }
    validate_private_file(&metadata)?;
    let mut data = Vec::new();
    file.take(4097).read_to_end(&mut data)?;
    if data.len() > 4096 {
        bail!("credential file exceeds size limit");
    }
    let credential: CredentialFile =
        serde_json::from_slice(&data).map_err(|_| anyhow!("invalid credential JSON"))?;
    validate_credential(&credential)?;
    if credential.kind != expected {
        bail!(
            "expected {expected:?} credential, found {:?}",
            credential.kind
        );
    }
    Ok(credential)
}

fn validate_credential(credential: &CredentialFile) -> Result<()> {
    if credential.version != CREDENTIAL_VERSION {
        bail!("unsupported credential version {}", credential.version);
    }
    if credential.id.is_empty()
        || credential.id.len() > 128
        || !credential
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("credential ID length is invalid");
    }
    if credential.display_name.trim().is_empty()
        || credential.display_name.len() > 128
        || credential.display_name.chars().any(char::is_control)
    {
        bail!("credential display name length is invalid");
    }
    if credential
        .secret_bytes()
        .map_err(|_| anyhow!("credential secret must be valid hexadecimal"))?
        .len()
        != 32
    {
        bail!("credential secret must be 32 bytes");
    }
    Ok(())
}

fn validate_private_file(metadata: &std::fs::Metadata) -> Result<()> {
    if !metadata.is_file()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.mode() & 0o7077 != 0
        || metadata.nlink() != 1
    {
        bail!("file must be a private, user-owned regular file with one link");
    }
    Ok(())
}

const fn kind_name(kind: CredentialKind) -> &'static str {
    match kind {
        CredentialKind::Agent => "agent",
        CredentialKind::App => "app",
        CredentialKind::Control => "control",
    }
}

fn parse_kind(value: &str) -> Result<CredentialKind> {
    match value {
        "agent" => Ok(CredentialKind::Agent),
        "app" => Ok(CredentialKind::App),
        "control" => Ok(CredentialKind::Control),
        _ => bail!("invalid credential kind in database"),
    }
}

/// Returns Unix time in milliseconds, clamped to zero before the epoch.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;
