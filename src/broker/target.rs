//! Settings opts into target rules separately from function-wide grants.
//! Earlier brokers only see Once, so a rollback cannot broaden a saved rule.
use super::*;

pub(super) fn specific(app: &str, function: &str) -> bool {
    app == "dev.enzim.Settings" && matches!(function, "desktop.open" | "settings.change")
}

// '#' cannot occur in a registered function id. The digest is authoritative.
// Only the subject of the permission is displayed in Settings, never payloads.
pub(super) fn rule(app: &str, function: &str, preview: Option<&str>) -> Option<String> {
    if !specific(app, function) {
        return None;
    }
    let mut args: Value = serde_json::from_str(preview?).ok()?;
    let label = if function == "desktop.open" {
        if args["folder"] == "" {
            args.as_object_mut()?.remove("folder");
        }
        let name = args["app"].as_str()?;
        if let Some(folder) = args.get("folder") {
            if !name.eq_ignore_ascii_case("Files") {
                return None;
            }
            format!("Files · {}", folder.as_str()?)
        } else {
            if name.trim().is_empty() {
                return None;
            }
            name.to_owned()
        }
    } else {
        let id = args["id"].as_str()?;
        if id.trim().is_empty() || args.get("value").is_none() {
            return None;
        }
        id.to_owned()
    };
    if label.len() > 256
        || label
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
    {
        return None;
    }
    Some(format!("{function}#{}#{label}", arguments_digest(&args)))
}
