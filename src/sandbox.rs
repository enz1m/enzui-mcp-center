//! Filesystem write confinement without remapping package-owner UIDs.
use anyhow::{Result, bail};
use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus,
};
use std::path::Path;

/// Call before runtime threads exist. Fail closed without Linux Landlock ABI 3.
/// Reads and Unix IPC retain ordinary DAC; writes are limited to private roots.
/// # Errors
/// Returns an error if the kernel cannot enforce the requested write restrictions or a root cannot be admitted.
pub fn restrict_writes(roots: &[&Path]) -> Result<()> {
    let handled =
        AccessFs::from_all(ABI::V3) & !(AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute);
    let allowed = handled
        & !(AccessFs::MakeChar | AccessFs::MakeBlock | AccessFs::MakeFifo | AccessFs::MakeSym);
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(handled)?
        .create()?;
    for root in roots {
        crate::config::validate_private_dir(root)?;
        ruleset = ruleset.add_rule(PathBeneath::new(PathFd::new(root)?, allowed))?;
    }
    // Child processes redirect standard streams without gaining a writable path.
    ruleset = ruleset.add_rule(PathBeneath::new(
        PathFd::new("/dev/null")?,
        AccessFs::WriteFile,
    ))?;
    let status = ruleset.restrict_self()?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        bail!("filesystem sandbox could not be fully enforced");
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confines_writes_and_preserves_owner_identity() {
        const CHILD: &str = "ENZUI_SANDBOX_TEST_ROOT";
        if let Some(root) = std::env::var_os(CHILD) {
            let root = std::path::PathBuf::from(root);
            let writable = root.join("state");
            crate::config::ensure_private_dir(&writable).unwrap();
            let outside = root.join("outside");
            std::fs::write(&outside, b"unchanged").unwrap();
            use std::os::unix::fs::MetadataExt;
            let owner = std::fs::metadata(&outside).unwrap().uid();
            restrict_writes(&[&writable]).unwrap();
            assert_eq!(std::fs::metadata(&outside).unwrap().uid(), owner);
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/null")
                .unwrap();
            std::fs::write(writable.join("allowed"), b"ok").unwrap();
            assert!(std::fs::write(&outside, b"changed").is_err());
            assert!(std::fs::remove_file(&outside).is_err());
            assert!(std::fs::create_dir(root.join("denied")).is_err());
            assert_eq!(std::fs::read(&outside).unwrap(), b"unchanged");
            std::fs::rename(writable.join("allowed"), writable.join("renamed")).unwrap();
            assert!(std::fs::rename(writable.join("renamed"), root.join("escape")).is_err());
            std::fs::remove_file(writable.join("renamed")).unwrap();
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sandbox::tests::confines_writes_and_preserves_owner_identity",
            ])
            .env(CHILD, root.path())
            .status()
            .unwrap();
        assert!(status.success());
    }
}
