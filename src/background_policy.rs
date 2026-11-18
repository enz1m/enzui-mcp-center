//! Future agent activation policy is separate from permission to call app tools.
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use anyhow::{Result, bail};
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sources {
    user: Option<bool>,
    agent: Option<bool>,
    #[serde(rename = "autostart")]
    _autostart: Option<bool>,
    #[serde(rename = "scheduled")]
    _scheduled: Option<bool>,
    #[serde(rename = "ongoing-work")]
    _ongoing_work: Option<bool>,
    #[serde(rename = "search")]
    _search: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema: u32,
    #[serde(deserialize_with = "unique_apps")]
    apps: BTreeMap<String, Sources>,
}

fn unique_apps<'de, D: Deserializer<'de>>(de: D) -> Result<BTreeMap<String, Sources>, D::Error> {
    struct Unique;
    impl<'de> Visitor<'de> for Unique {
        type Value = BTreeMap<String, Sources>;
        fn expecting(&self, fmt: &mut std::fmt::Formatter) -> std::fmt::Result {
            fmt.write_str("at most 128 unique application policies")
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut values = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, Sources>()? {
                if key.len() > 127 || values.len() >= 128 || values.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom(
                        "invalid or duplicate application policy",
                    ));
                }
            }
            Ok(values)
        }
    }
    de.deserialize_map(Unique)
}

pub(crate) fn installed_agent_allowed(app: &str) -> Result<bool> {
    let uid = nix::unistd::Uid::current();
    let user =
        nix::unistd::User::from_uid(uid)?.ok_or_else(|| anyhow::anyhow!("user unavailable"))?;
    let path = user
        .dir
        .join(".local/state/enzimos/background-apps/policy.json");
    agent_allowed(&path, app, uid.as_raw())
}

fn agent_allowed(path: &Path, app: &str, uid: u32) -> Result<bool> {
    let mut ancestor = path.parent();
    while let Some(parent) = ancestor {
        let metadata = match std::fs::symlink_metadata(parent) {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ancestor = parent.parent();
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        if !metadata.is_dir() || ![0, uid].contains(&metadata.uid()) || metadata.mode() & 0o022 != 0
        {
            bail!("background policy parent is untrusted");
        }
        ancestor = parent.parent();
    }
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(path)
    {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error.into()),
    };
    let before = file.metadata()?;
    if !before.is_file()
        || before.uid() != uid
        || before.mode() & 0o077 != 0
        || before.nlink() != 1
        || before.len() > 65536
    {
        bail!("background policy file is untrusted or too large");
    }
    let mut data = Vec::new();
    file.by_ref().take(65537).read_to_end(&mut data)?;
    let after = file.metadata()?;
    if data.len() as u64 != before.len()
        || (
            before.len(),
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        ) != (
            after.len(),
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        )
    {
        bail!("background policy changed during read");
    }
    let policy: Policy = serde_json::from_slice(&data)?;
    if policy.schema != 1
        || policy
            .apps
            .values()
            .any(|sources| sources.user == Some(false))
    {
        bail!("background policy schema or direct user activation is invalid");
    }
    Ok(policy
        .apps
        .get(app)
        .and_then(|sources| sources.agent)
        .unwrap_or(true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    fn fixture() -> (tempfile::TempDir, PathBuf, u32) {
        let root = tempfile::Builder::new()
            .prefix("background-policy-")
            .tempdir_in(std::env::current_dir().unwrap())
            .unwrap();
        let path = root.path().join("policy.json");
        (root, path, nix::unistd::Uid::current().as_raw())
    }
    fn write(path: &Path, body: &str) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[test]
    fn future_agent_denial_does_not_disable_other_sources() {
        let (_root, path, uid) = fixture();
        assert!(agent_allowed(&path, "org.enzui.Files", uid).unwrap());
        write(
            &path,
            r#"{"schema":1,"apps":{"org.enzui.Files":{"agent":false,"user":true,"autostart":true}}}"#,
        );
        assert!(!agent_allowed(&path, "org.enzui.Files", uid).unwrap());
        assert!(agent_allowed(&path, "dev.enzui.Settings", uid).unwrap());
        for agent in [false, true] {
            for search in [false, true] {
                let body = serde_json::json!({"schema":1,"apps":{"org.enzui.Files":{"agent":agent,"search":search}}});
                write(&path, &body.to_string());
                assert_eq!(agent_allowed(&path, "org.enzui.Files", uid).unwrap(), agent);
            }
        }
    }
    #[test]
    fn malformed_duplicate_and_unknown_fields_fail_closed() {
        let (_root, path, uid) = fixture();
        for body in [
            r#"{"schema":1,"apps":{"app":{},"app":{}}}"#,
            r#"{"schema":1,"apps":{"app":{"agent":true,"agent":false}}}"#,
            r#"{"schema":1,"apps":{"app":{"user":false}}}"#,
            r#"{"schema":1,"apps":{"app":{"grant_tools":true}}}"#,
            r#"{"schema":1,"apps":{"app":{"search":"yes"}}}"#,
            r#"{"schema":1,"apps":{"app":{"search":false,"search":true}}}"#,
        ] {
            write(&path, body);
            assert!(agent_allowed(&path, "app", uid).is_err());
        }
    }
    #[test]
    fn symlink_fifo_and_shared_policy_file_fail_closed() {
        let (root, path, uid) = fixture();
        std::os::unix::fs::symlink(root.path().join("absent"), &path).unwrap();
        assert!(agent_allowed(&path, "app", uid).is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(
            std::process::Command::new("/usr/bin/mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        assert!(agent_allowed(&path, "app", uid).is_err());
        std::fs::remove_file(&path).unwrap();
        write(&path, r#"{"schema":1,"apps":{}}"#);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(agent_allowed(&path, "app", uid).is_err());
    }
}
