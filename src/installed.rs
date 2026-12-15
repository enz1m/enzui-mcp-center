//! Admission and activation of reviewed installed application manifests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::broker::{AppValidators, validate_registration};
use crate::protocol::{AppRegistration, CredentialKind, WireRole};
use crate::store::{Store, read_credential, write_credential};

const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_MANIFESTS: usize = 64;
/// Skipped manifests are retried at least this often even if unchanged: their
/// failure may come from the store or a credential file rather than the file.
const SKIPPED_RETRY: std::time::Duration = std::time::Duration::from_secs(60);
/// Capability required of an app that can present user consent.
pub const REVIEW_CAPABILITY: &str = "ui.user_review";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
/// Reviewed app registration and its fixed activation unit.
pub struct InstalledManifest {
    /// Manifest format version; unsupported versions are refused.
    pub schema: u32,
    /// Application identity and the exact function contracts it advertises.
    pub registration: AppRegistration,
    /// Fixed per-user systemd unit admitted for on-demand activation.
    pub activation_unit: String,
}

#[derive(Clone)]
pub(crate) struct InstalledApp {
    /// Application identity and the exact function contracts it advertises.
    pub registration: Arc<AppRegistration>,
    pub validators: Arc<AppValidators>,
    pub unit: String,
    pub secret_digest: [u8; 32],
}

#[derive(Clone, PartialEq, Eq)]
struct FileStamp {
    device: u64,
    inode: u64,
    length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    mode: u32,
    owner: u32,
    links: u64,
}

impl From<&std::fs::Metadata> for FileStamp {
    fn from(value: &std::fs::Metadata) -> Self {
        Self {
            device: value.dev(),
            inode: value.ino(),
            length: value.len(),
            modified: (value.mtime(), value.mtime_nsec()),
            changed: (value.ctime(), value.ctime_nsec()),
            mode: value.mode(),
            owner: value.uid(),
            links: value.nlink(),
        }
    }
}

type ManifestSignature = Vec<(PathBuf, FileStamp)>;

/// Admitted installed app records and their enrolled credentials.
pub struct InstalledCatalog {
    roots: Vec<PathBuf>,
    /// Flatpak installations (`/var/lib/flatpak/app`) whose deployed apps ship
    /// `share/enzui/agent-apps/APP_ID.json`; see [`Self::with_flatpak_roots`].
    flatpak_roots: Vec<PathBuf>,
    credentials: PathBuf,
    signature: Option<ManifestSignature>,
    /// Manifests the last load skipped, with the stamp and error then seen.
    skipped: BTreeMap<PathBuf, (FileStamp, String)>,
    retry_skipped_at: Option<std::time::Instant>,
    pub(crate) apps: Arc<BTreeMap<String, InstalledApp>>,
}

impl InstalledCatalog {
    /// Loads the reviewed installed application roots.
    ///
    /// # Errors
    /// Rejects unsafe roots, invalid manifests or unavailable credentials.
    pub fn new(roots: Vec<PathBuf>, credentials: PathBuf) -> Result<Self> {
        if roots.len() > 8 || roots.iter().any(|p| !p.is_absolute()) {
            bail!("invalid installed catalog roots");
        }
        crate::config::ensure_private_dir(&credentials)?;
        Ok(Self {
            roots,
            flatpak_roots: Vec::new(),
            credentials,
            signature: None,
            skipped: BTreeMap::new(),
            retry_skipped_at: None,
            apps: Arc::default(),
        })
    }

    /// Also admits apps deployed in these Flatpak installations, owned like
    /// the package roots (root or this user, writable by no one else). A
    /// deploy directory is named by its app ID, so a manifest there speaks
    /// only for its own app. Such an app
    /// starts through `enzimos-agent-flatpak@APP_ID.service`, which runs it with
    /// `flatpak run` in its sandbox; a natively installed app of the same ID
    /// takes precedence.
    ///
    /// # Errors
    /// Rejects relative roots or more than eight.
    pub fn with_flatpak_roots(mut self, roots: Vec<PathBuf>) -> Result<Self> {
        if roots.len() > 8 || roots.iter().any(|p| !p.is_absolute()) {
            bail!("invalid Flatpak installation roots");
        }
        self.flatpak_roots = roots;
        Ok(self)
    }

    /// Rebuild after every change, including overflow and directory replacement.
    /// Arm each parent before looking up its children so a concurrent deployment
    /// either appears in the following scan or makes the descriptor readable.
    pub(crate) fn watch(&self) -> Result<std::os::fd::OwnedFd> {
        use nix::sys::inotify::{AddWatchFlags as Mask, InitFlags, Inotify};
        let events = Inotify::init(InitFlags::IN_NONBLOCK | InitFlags::IN_CLOEXEC)?;
        let watch = |path: &Path| -> Result<()> {
            let mask = Mask::IN_ONLYDIR
                | Mask::IN_CREATE
                | Mask::IN_DELETE
                | Mask::IN_MOVE
                | Mask::IN_DELETE_SELF
                | Mask::IN_MOVE_SELF
                | Mask::IN_ATTRIB
                | Mask::IN_CLOSE_WRITE
                | Mask::IN_MODIFY;
            for ancestor in path.ancestors() {
                match events.add_watch(ancestor, mask) {
                    Ok(_) => return Ok(()),
                    Err(nix::errno::Errno::ENOENT) => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            bail!("no catalog ancestor available")
        };
        for root in &self.roots {
            watch(root)?;
        }
        let mut count = 0;
        for root in &self.flatpak_roots {
            watch(root)?;
            if !root.try_exists()? {
                continue;
            }
            trusted(&std::fs::symlink_metadata(root)?)?;
            for entry in std::fs::read_dir(root)? {
                count += 1;
                if count > MAX_MANIFESTS {
                    bail!("too many deployment watches");
                }
                let app = entry?.path();
                let Some(id) = app.file_name().and_then(|name| name.to_str()) else {
                    continue;
                };
                if crate::broker::validate_identifier(id, "app ID").is_err() {
                    continue;
                }
                watch(&app)?;
                let branch = app.join("current");
                watch(&branch)?;
                watch(&branch.join("active/files/share/enzui/agent-apps"))?;
            }
        }
        Ok(events.into())
    }

    pub(crate) fn refresh(&mut self, store: &Store) -> Result<Vec<String>> {
        let result = self.load(store);
        if result.is_err() {
            // An unreadable catalog cannot establish that app contracts were removed.
            self.signature = None;
        }
        result
    }

    fn load(&mut self, store: &Store) -> Result<Vec<String>> {
        let mut paths = Vec::new();
        for root in &self.roots {
            if !root.try_exists()? {
                continue;
            }
            let metadata = std::fs::symlink_metadata(root)?;
            trusted(&metadata)?;
            if !metadata.is_dir() {
                bail!("catalog root must be a directory");
            }
            for entry in std::fs::read_dir(root)? {
                let p = entry?.path();
                if p.extension().is_some_and(|e| e == "json") {
                    paths.push(p);
                }
                if paths.len() > MAX_MANIFESTS {
                    bail!("installed catalog limit exceeded");
                }
            }
        }
        paths.sort();
        // A native installation owns the shared app ID when both formats are present.
        let mut deployed = Vec::new();
        for root in &self.flatpak_roots {
            if !root.try_exists()? {
                continue;
            }
            let metadata = std::fs::symlink_metadata(root)?;
            trusted(&metadata)?;
            if !metadata.is_dir() {
                bail!("Flatpak installation must be a directory");
            }
            for entry in std::fs::read_dir(root)? {
                let entry = entry?;
                let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if crate::broker::validate_identifier(&id, "app ID").is_err() {
                    continue;
                }
                let p = entry
                    .path()
                    .join("current/active/files/share/enzui/agent-apps")
                    .join(format!("{id}.json"));
                if p.try_exists()? {
                    deployed.push(p);
                }
                if paths.len() + deployed.len() > MAX_MANIFESTS {
                    bail!("installed catalog limit exceeded");
                }
            }
        }
        deployed.sort();
        paths.extend(deployed);
        let mut signature = Vec::new();
        for p in &paths {
            let m = std::fs::symlink_metadata(p)?;
            signature.push((p.clone(), FileStamp::from(&m)));
        }
        // A skipped manifest counts as unchanged until its stamp changes, so one
        // bad file does not turn every refresh into a full reload.
        if self.signature.as_ref() == Some(&signature)
            && self
                .retry_skipped_at
                .is_none_or(|at| std::time::Instant::now() < at)
        {
            return Ok(Vec::new());
        }
        let mut apps = BTreeMap::new();
        let mut skipped = BTreeMap::new();
        for (path, stamp) in &signature {
            match self.load_one(store, path, &apps) {
                Ok(Some((id, app))) => {
                    apps.insert(id, app);
                }
                Ok(None) => {}
                Err(error) => {
                    let error = format!("{error:#}");
                    if self.skipped.get(path) != Some(&(stamp.clone(), error.clone())) {
                        eprintln!(
                            "enzui-center: skipping installed manifest {}: {error}",
                            path.display()
                        );
                    }
                    skipped.insert(path.clone(), (stamp.clone(), error));
                }
            }
        }
        self.finish_load(store, apps, signature, skipped)
    }

    fn load_one(
        &self,
        store: &Store,
        path: &Path,
        apps: &BTreeMap<String, InstalledApp>,
    ) -> Result<Option<(String, InstalledApp)>> {
        {
            let flatpak = self.flatpak_roots.iter().any(|root| path.starts_with(root));
            let manifest = read_manifest_from(path, flatpak)?;
            let id = manifest.registration.app.id.clone();
            if apps.contains_key(&id) {
                bail!("duplicate installed app identity");
            }
            let validators = validate_registration(&manifest.registration)?;
            let credential = self.credentials.join(format!("{id}.credential.json"));
            let identities = store.list_credentials()?;
            if let Some(existing) = identities.iter().find(|c| c.id == id) {
                if existing.kind != CredentialKind::App {
                    bail!("installed identity conflicts with another role");
                }
                if existing.revoked {
                    return Ok(None);
                }
                // Do not silently replace lost credentials or resurrect a revoked enrollment.
                let active = store
                    .credential(&id, WireRole::App)?
                    .ok_or_else(|| anyhow::anyhow!("app identity unavailable"))?;
                if !credential.try_exists()? {
                    write_credential(
                        &credential,
                        &crate::protocol::CredentialFile {
                            version: crate::protocol::CREDENTIAL_VERSION,
                            kind: CredentialKind::App,
                            id: id.clone(),
                            display_name: active.display_name.clone(),
                            secret: hex::encode(&active.secret),
                        },
                    )?;
                }
                let file = read_credential(&credential, CredentialKind::App)?;
                if file.id != id || file.secret_bytes()? != active.secret {
                    bail!("installed credential mismatch");
                }
            } else {
                // A failed write before enrollment can leave an unreadable credential.
                let existing = if credential.try_exists()? {
                    match read_credential(&credential, CredentialKind::App) {
                        Ok(file) => Some(file),
                        Err(_) => {
                            std::fs::remove_file(&credential)?;
                            None
                        }
                    }
                } else {
                    None
                };
                let file = if let Some(file) = existing {
                    file
                } else {
                    let file = crate::crypto::make_credential(
                        CredentialKind::App,
                        &id,
                        &manifest.registration.app.name,
                    );
                    write_credential(&credential, &file)?;
                    file
                };
                if file.id != id {
                    bail!("installed credential identity mismatch");
                }
                store.enroll(&file)?;
            }
            let active = store
                .credential(&id, WireRole::App)?
                .ok_or_else(|| anyhow::anyhow!("app identity unavailable"))?;
            let contracts = manifest
                .registration
                .functions
                .iter()
                .map(|f| {
                    Ok((
                        f.id.clone(),
                        hex::encode(Sha256::digest(serde_json::to_vec(f)?)),
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            store.observe_contracts(&id, &contracts)?;
            let unit = if flatpak {
                format!("enzimos-agent-flatpak@{id}.service")
            } else {
                manifest.activation_unit
            };
            Ok(Some((
                id,
                InstalledApp {
                    registration: Arc::new(manifest.registration),
                    validators: Arc::new(validators),
                    unit,
                    secret_digest: Sha256::digest(active.secret).into(),
                },
            )))
        }
    }

    fn finish_load(
        &mut self,
        store: &Store,
        apps: BTreeMap<String, InstalledApp>,
        signature: ManifestSignature,
        skipped: BTreeMap<PathBuf, (FileStamp, String)>,
    ) -> Result<Vec<String>> {
        let changed = self
            .apps
            .keys()
            .chain(apps.keys())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|id| match (self.apps.get(*id), apps.get(*id)) {
                (Some(a), Some(b)) => {
                    a.unit != b.unit
                        || serde_json::to_vec(&a.registration).ok()
                            != serde_json::to_vec(&b.registration).ok()
                }
                _ => true,
            })
            .cloned()
            .collect::<Vec<_>>();
        // A skipped manifest cannot establish that an app was uninstalled.
        let complete = skipped.is_empty();
        if complete {
            for id in self.apps.keys().filter(|id| !apps.contains_key(*id)) {
                store.observe_contracts(id, &[])?;
            }
        }
        store.sync_installed_apps(&apps.keys().cloned().collect::<Vec<_>>(), complete)?;
        self.apps = Arc::new(apps);
        self.signature = Some(signature);
        self.retry_skipped_at = (!complete).then(|| std::time::Instant::now() + SKIPPED_RETRY);
        self.skipped = skipped;
        Ok(changed)
    }
}

fn trusted(m: &std::fs::Metadata) -> Result<()> {
    if (m.uid() != 0 && m.uid() != nix::unistd::Uid::effective().as_raw()) || m.mode() & 0o7022 != 0
    {
        bail!("installed catalog must be root/user owned and not writable by others");
    }
    Ok(())
}

/// Reads and admits one bounded installed application manifest.
///
/// # Errors
/// Rejects unsafe file metadata, malformed JSON, unsupported versions or invalid registration and activation contracts.
pub fn read_manifest(path: &Path) -> Result<InstalledManifest> {
    read_manifest_from(path, false)
}

// A Flatpak deploy hardlinks its files into the installation's OSTree
// repository, so its manifest has several links by design.
fn read_manifest_from(path: &Path, flatpak: bool) -> Result<InstalledManifest> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    trusted(&m)?;
    if !m.is_file() || (m.nlink() != 1 && !flatpak) || m.len() > MAX_MANIFEST_BYTES {
        bail!("invalid installed manifest file");
    }
    let mut bytes = Vec::new();
    (&file)
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if FileStamp::from(&file.metadata()?) != FileStamp::from(&m) {
        bail!("installed manifest changed while reading");
    }
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        bail!("manifest exceeds bound");
    }
    let manifest: InstalledManifest = serde_json::from_slice(&bytes)?;
    let id = &manifest.registration.app.id;
    validate_registration(&manifest.registration)?;
    if manifest.schema != 1
        || path.file_stem().and_then(|s| s.to_str()) != Some(id)
        || manifest.activation_unit != format!("enzui-agent-{id}.service")
    {
        bail!("manifest filename, schema or activation unit mismatch");
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{File, FileTimes};
    use std::os::unix::fs::PermissionsExt;

    fn fixture() -> (tempfile::TempDir, PathBuf, Store, InstalledCatalog) {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = directory.path().join("manifests");
        std::fs::create_dir(&root).unwrap();
        let path = root.join("dev.enzim.Lifecycle.json");
        let manifest = serde_json::json!({
            "schema": 1,
            "activation_unit": "enzui-agent-dev.enzim.Lifecycle.service",
            "registration": {
                "app": {"id": "dev.enzim.Lifecycle", "name": "Lifecycle", "description": "Fixture", "version": "1"},
                "functions": [{"id": "read", "title": "Read", "description": "Read fixture data",
                    "input_schema": {"type": "object"}, "output_schema": {"type": "object"},
                    "risk": "read_only", "allowed_consent": ["once"]}]
            }
        });
        std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let store = Store::open(&directory.path().join("center.db")).unwrap();
        let mut catalog =
            InstalledCatalog::new(vec![root], directory.path().join("credentials")).unwrap();
        catalog.refresh(&store).unwrap();
        (directory, path, store, catalog)
    }

    #[test]
    fn flatpak_deploys_are_admitted_under_their_own_id() {
        let (directory, native, store, catalog) = fixture();
        let installation = directory.path().join("flatpak/app");
        let deploy = |id: &str, names: &str| {
            let commit = installation.join(id).join("x86_64/stable/0123abcd");
            let manifests = commit.join("files/share/enzui/agent-apps");
            std::fs::create_dir_all(&manifests).unwrap();
            std::os::unix::fs::symlink("x86_64/stable", installation.join(id).join("current"))
                .unwrap();
            std::os::unix::fs::symlink(
                "0123abcd",
                installation.join(id).join("x86_64/stable/active"),
            )
            .unwrap();
            let text = std::fs::read_to_string(&native)
                .unwrap()
                .replace("dev.enzim.Lifecycle", names);
            let path = manifests.join(format!("{id}.json"));
            std::fs::write(&path, text).unwrap();
            // The installation's repository holds the same object.
            std::fs::hard_link(&path, directory.path().join(format!("{id}.object"))).unwrap();
        };
        deploy("dev.enzim.Calendar", "dev.enzim.Calendar");
        deploy("dev.enzim.Lifecycle", "dev.enzim.Lifecycle");
        deploy("dev.enzim.Imposter", "dev.enzim.Unclaimed");
        let mut catalog = catalog.with_flatpak_roots(vec![installation]).unwrap();
        catalog.refresh(&store).unwrap();
        assert_eq!(
            catalog.apps["dev.enzim.Calendar"].unit,
            "enzimos-agent-flatpak@dev.enzim.Calendar.service"
        );
        assert_eq!(
            catalog.apps["dev.enzim.Lifecycle"].unit,
            "enzui-agent-dev.enzim.Lifecycle.service"
        );
        assert_eq!(catalog.apps.len(), 2);
    }

    #[test]
    fn cached_manifest_gaining_a_hardlink_disables_identity_until_revalidated() {
        let (directory, path, store, mut catalog) = fixture();
        let before = path.metadata().unwrap();
        let alias = directory.path().join("alias");
        std::fs::hard_link(&path, &alias).unwrap();
        let after = path.metadata().unwrap();
        assert_eq!(before.ino(), after.ino());
        assert_eq!(before.len(), after.len());
        assert_eq!(before.modified().unwrap(), after.modified().unwrap());
        catalog.refresh(&store).unwrap();
        assert!(catalog.apps.is_empty());
        assert_eq!(
            store.installed_app_enabled("dev.enzim.Lifecycle").unwrap(),
            Some(false)
        );
        std::fs::remove_file(alias).unwrap();
        catalog.refresh(&store).unwrap();
        assert!(catalog.apps.contains_key("dev.enzim.Lifecycle"));
        assert_eq!(
            store.installed_app_enabled("dev.enzim.Lifecycle").unwrap(),
            Some(true)
        );
    }

    #[test]
    fn skipped_manifest_is_not_reloaded_until_its_stamp_changes() {
        let (_directory, path, store, mut catalog) = fixture();
        let bad = path.with_file_name("dev.enzim.Broken.json");
        std::fs::write(&bad, b"{").unwrap();
        catalog.refresh(&store).unwrap();
        assert!(catalog.apps.contains_key("dev.enzim.Lifecycle"));
        let first = catalog.skipped[&bad].clone();
        let signature = catalog.signature.as_ref().map(std::vec::Vec::len);
        assert_eq!(signature, Some(2));
        let apps = Arc::clone(&catalog.apps);
        catalog.refresh(&store).unwrap();
        assert!(Arc::ptr_eq(&apps, &catalog.apps));
        catalog.retry_skipped_at = Some(std::time::Instant::now());
        catalog.refresh(&store).unwrap();
        assert!(!Arc::ptr_eq(&apps, &catalog.apps));
        assert!(catalog.skipped[&bad] == first);
        let apps = Arc::clone(&catalog.apps);
        std::fs::write(&bad, b"{}").unwrap();
        catalog.refresh(&store).unwrap();
        assert!(!Arc::ptr_eq(&apps, &catalog.apps));
        assert!(catalog.skipped[&bad].0 != first.0);
        std::fs::remove_file(&bad).unwrap();
        catalog.refresh(&store).unwrap();
        assert!(catalog.skipped.is_empty());
        assert!(catalog.retry_skipped_at.is_none());
    }

    #[test]
    fn cached_same_size_manifest_edit_with_restored_mtime_changes_the_contract() {
        let (_directory, path, store, mut catalog) = fixture();
        let before = path.metadata().unwrap();
        let bytes = std::fs::read_to_string(&path).unwrap();
        let edited = bytes.replace("\"name\":\"Lifecycle\"", "\"name\":\"Different\"");
        assert_ne!(bytes, edited);
        assert_eq!(bytes.len(), edited.len());
        std::fs::write(&path, edited).unwrap();
        File::open(&path)
            .unwrap()
            .set_times(FileTimes::new().set_modified(before.modified().unwrap()))
            .unwrap();
        let after = path.metadata().unwrap();
        assert_eq!(before.ino(), after.ino());
        assert_eq!(before.len(), after.len());
        assert_eq!(before.modified().unwrap(), after.modified().unwrap());
        catalog.refresh(&store).unwrap();
        assert_eq!(
            catalog.apps["dev.enzim.Lifecycle"].registration.app.name,
            "Different"
        );
    }
}
