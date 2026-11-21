//! Private runtime and persistent-state paths for the broker.

use std::env;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// Private namespace beneath the user's runtime and state roots.
pub const RUNTIME_SUBDIR: &str = "enzui";
/// Broker listener name inside its admitted runtime directory.
pub const SOCKET_NAME: &str = "center.sock";

/// Resolves the per-user broker runtime directory.
///
/// Without XDG_RUNTIME_DIR, as when an MCP client starts its servers with a
/// reduced environment, the login's runtime directory `/run/user/UID` is used
/// when it is a directory this user owns and nobody else can enter.
///
/// # Errors
/// Rejects a missing or non-absolute runtime root.
pub fn runtime_dir() -> Result<PathBuf> {
    let root = match env::var_os("XDG_RUNTIME_DIR") {
        Some(root) => PathBuf::from(root),
        None => login_runtime_dir(Path::new("/run/user")).context(
            "XDG_RUNTIME_DIR is not set and /run/user/UID is not this user's private directory",
        )?,
    };
    if !root.is_absolute() {
        bail!("XDG_RUNTIME_DIR must be absolute");
    }
    Ok(root.join(RUNTIME_SUBDIR))
}

fn login_runtime_dir(base: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let root = base.join(nix::unistd::Uid::effective().as_raw().to_string());
    let metadata = std::fs::symlink_metadata(&root).ok()?;
    (metadata.is_dir()
        && metadata.uid() == nix::unistd::Uid::effective().as_raw()
        && metadata.mode() & 0o077 == 0)
        .then_some(root)
}

/// Resolves the broker listener path.
///
/// # Errors
/// Rejects a missing or non-absolute runtime root.
pub fn socket_path() -> Result<PathBuf> {
    Ok(runtime_dir()?.join(SOCKET_NAME))
}

/// Resolves persistent broker state from XDG_STATE_HOME or HOME.
///
/// # Errors
/// Rejects an unavailable home fallback or a non-absolute state root.
pub fn state_dir() -> Result<PathBuf> {
    let root = match env::var_os("XDG_STATE_HOME").filter(|path| !path.is_empty()) {
        Some(path) => PathBuf::from(path),
        None => {
            let home = env::var_os("HOME").context("HOME is not set")?;
            PathBuf::from(home).join(".local/state")
        }
    };
    if !root.is_absolute() {
        bail!("state directory must be absolute");
    }
    Ok(root.join(RUNTIME_SUBDIR))
}

/// Resolves the persistent broker database path.
///
/// # Errors
/// Rejects an unavailable or non-absolute state root.
pub fn database_path() -> Result<PathBuf> {
    Ok(state_dir()?.join("center.db"))
}

/// Resolves the private control credential path.
///
/// # Errors
/// Rejects an unavailable or non-absolute state root.
pub fn control_credential_path() -> Result<PathBuf> {
    Ok(state_dir()?.join("control.credential.json"))
}

/// Creates a private directory or validates an existing one without changing its permissions.
///
/// # Errors
/// Rejects creation failures, symlinks, another owner or a mode other than 0700.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .with_context(|| format!("create private directory {}", path.display()))?;
    validate_private_dir(path)
}

/// Returns the containing directory, using the current directory for bare filenames.
///
/// # Errors
/// Rejects paths with no containing directory.
pub fn parent_directory(path: &Path) -> Result<&Path> {
    let parent = path.parent().context("file path has no parent")?;
    Ok(if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    })
}

/// Admits an existing same-user, mode-0700 directory without following symlinks.
///
/// # Errors
/// Rejects metadata failures, wrong ownership, type or permissions.
pub fn validate_private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.mode() & 0o7777 != 0o700
    {
        bail!("directory must be owned by the current user, mode 0700, and not a symlink");
    }
    Ok(())
}

/// Admits a same-user mode-0600 socket inside a private directory.
///
/// # Errors
/// Rejects metadata failures, symlinks, wrong ownership, type or permissions.
pub fn validate_socket(path: &Path) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    validate_private_dir(parent_directory(path)?)?;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.mode() & 0o7777 != 0o600
    {
        bail!("socket must be owned by the current user, mode 0600, and not a symlink");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn login_runtime_directory_must_be_private_and_owned() {
        let base = tempfile::tempdir().unwrap();
        assert_eq!(login_runtime_dir(base.path()), None);
        let own = base
            .path()
            .join(nix::unistd::Uid::effective().as_raw().to_string());
        std::fs::create_dir(&own).unwrap();
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(login_runtime_dir(base.path()), None);
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(login_runtime_dir(base.path()), Some(own.clone()));
        let elsewhere = base.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir(&own).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &own).unwrap();
        assert_eq!(login_runtime_dir(base.path()), None);
    }

    #[test]
    fn private_directory_does_not_follow_symlink_or_chmod_existing_public_directory() {
        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("private");
        ensure_private_dir(&private).unwrap();
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&private, &alias).unwrap();
        assert!(ensure_private_dir(&alias).is_err());
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ensure_private_dir(&private).is_err());
        assert_eq!(
            std::fs::metadata(private).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
}
