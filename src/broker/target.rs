//! Settings opts into target rules separately from function-wide grants.
//! Earlier brokers only see Once, so a rollback cannot broaden a saved rule.
use super::*;

pub(super) fn specific(app: &str, function: &str) -> bool {
    // A numeric tab/window handle can be recycled, even within a chat.
    if app == "dev.enzim.Browser" {
        return !matches!(function, "list_containers" | "list_windows");
    }
    matches!(
        (app, function),
        ("dev.enzim.Settings", "desktop.open" | "settings.change")
            | ("dev.enzim.Files", "open_folder")
            | ("dev.enzim.Text", "read_document" | "switch_document")
            | (
                "dev.enzim.Mail",
                "list_messages" | "select_mailbox" | "review_status"
            )
            | ("dev.enzim.Calendar", "list_events" | "go_to_date")
    )
}

// '#' cannot occur in a registered function id. The digest is authoritative.
// Only the subject of the permission is displayed in Settings, never payloads.
pub(super) fn rule(app: &str, function: &str, preview: Option<&str>) -> Option<String> {
    if !specific(app, function) {
        return None;
    }
    let mut args: Value = serde_json::from_str(preview?).ok()?;
    if app == "dev.enzim.Browser" && function != "new_page" {
        return None;
    }
    let label = match function {
        "new_page" if app == "dev.enzim.Browser" => {
            let url = args["url"].as_str()?;
            // Never store credentials, query strings, fragments or search text.
            if args.get("window_id").is_some()
                || !url.starts_with("https://")
                || url.contains(['@', '?', '#'])
                || url.chars().any(char::is_whitespace)
            {
                return None;
            }
            let label = format!(
                "{} · {}",
                args["container"].as_str().unwrap_or("default"),
                url
            );
            args.as_object_mut()?.remove("timeout_ms");
            label
        }
        "open_folder" => {
            let parent = args["parent"].as_str()?;
            let name = args["name"].as_str()?;
            if parent.is_empty() || name.contains('/') || matches!(name, "" | "." | "..") {
                return None;
            }
            format!("{}/{}", parent.trim_end_matches('/'), name)
        }
        "read_document" | "switch_document" => args["document_id"].as_str()?.to_owned(),
        "list_messages" | "select_mailbox" => {
            let mailbox = args["mailbox"].as_str()?.to_owned();
            // The grant covers the selected mailbox, including later pages.
            args = json!({"mailbox":mailbox});
            mailbox
        }
        "review_status" => format!(
            "{} · {}",
            args["account"].as_str()?,
            args["review_id"].as_str()?
        ),
        "list_events" => format!("{} – {}", args["from"].as_str()?, args["to"].as_str()?),
        "go_to_date" => args["date"].as_str()?.to_owned(),
        "desktop.open" => {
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
        }
        "settings.change" => {
            let id = args["id"].as_str()?;
            if id.trim().is_empty() || args.get("value").is_none() {
                return None;
            }
            format!("{id} = {}", args["value"])
        }
        _ => return None,
    };
    if label.trim().is_empty()
        || label.len() > 256
        || label
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
    {
        return None;
    }
    Some(format!("{function}#{}#{label}", arguments_digest(&args)))
}

// Once still matches the complete call, even when a remembered rule covers several pages.
pub(super) fn once_key(digest: &str, rule: Option<&str>) -> String {
    rule.map_or_else(|| digest.to_owned(), |id| format!("{digest}#{id}"))
}
