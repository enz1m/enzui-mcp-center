//! Which app-wide grant a function needs. Agents have no influence on this.
use super::*;
use crate::protocol::{AppGrant, FunctionRisk};

const BROWSER: &str = "dev.enzim.Browser";

/// The smallest grant that covers the function, or `None` when no grant may.
pub(crate) fn required(app: &str, function: &FunctionDescriptor) -> Option<AppGrant> {
    let id = function.id.as_str();
    if app == BROWSER {
        // Pages act on accounts and can send anything, whatever the declared risk.
        return match (id, function.risk) {
            (
                "list_windows" | "list_containers" | "list_pages" | "take_snapshot"
                | "take_screenshot" | "wait_for",
                FunctionRisk::ReadOnly | FunctionRisk::SensitiveRead,
            ) => Some(AppGrant::Look),
            ("select_page" | "scroll", FunctionRisk::Mutating) => Some(AppGrant::Change),
            _ => None,
        };
    }
    // Launching is offered per application; a grant for Settings must not include it.
    if (app, id) == ("dev.enzim.Settings", "desktop.open") {
        return None;
    }
    let by_risk = match function.risk {
        FunctionRisk::ReadOnly | FunctionRisk::SensitiveRead => AppGrant::Look,
        FunctionRisk::Mutating => AppGrant::Change,
        FunctionRisk::Destructive | FunctionRisk::ExternalSideEffect => AppGrant::Everything,
    };
    let once_only = function.allowed_consent.as_slice() == [ConsentScope::Once]
        && !function
            .required_capabilities
            .iter()
            .any(|c| c == "consent.exact-target");
    // An app that refuses remembered consent is only overruled for these functions.
    let reviewed = matches!(
        (app, id),
        (
            "dev.enzim.Settings",
            "settings.set"
                | "settings.set_system"
                | "settings.search"
                | "settings.read"
                | "desktop.status"
                | "desktop.downloads"
        ) | ("dev.enzim.Text", "insert_text" | "append_text")
            | ("dev.enzim.Mail", "move_message")
            | ("dev.enzim.Weather", "selected_forecast")
            | ("dev.enzim.Clock", "start_timer")
    );
    Some(if once_only && !reviewed {
        AppGrant::Everything
    } else {
        by_risk
    })
}

/// Whether the call reaches other people without a review of its own in the app.
/// Outside content could have asked for it, and it cannot be taken back.
pub(super) fn sends_unreviewed(function: &FunctionDescriptor) -> bool {
    function.risk == FunctionRisk::ExternalSideEffect
        && !function
            .required_capabilities
            .iter()
            .any(|c| c == crate::installed::REVIEW_CAPABILITY)
}

/// The grants a person can give in this app.
pub(crate) fn available(app: &str) -> Vec<AppGrant> {
    let mut grants = vec![AppGrant::Look, AppGrant::Change];
    if app != BROWSER {
        grants.push(AppGrant::Everything);
    }
    grants
}

/// The grants a consent request offers: the smallest that covers the call and
/// the next one up, never less than the agent already has.
pub(super) fn offered(
    app: &str,
    required: Option<AppGrant>,
    current: Option<AppGrant>,
) -> Vec<AppGrant> {
    let Some(required) = required else {
        return Vec::new();
    };
    available(app)
        .into_iter()
        .filter(|grant| *grant >= required)
        .take(2)
        .filter(|grant| current.is_none_or(|current| *grant >= current))
        .collect()
}

/// What the store remembers about each advertised function.
pub(crate) fn contracts(registration: &AppRegistration) -> Result<Vec<crate::store::Contract>> {
    registration
        .functions
        .iter()
        .map(|function| {
            // Being able to describe a call does not change what was agreed to.
            let mut contract = function.clone();
            contract
                .required_capabilities
                .retain(|capability| capability != super::subject::DESCRIBE_CAPABILITY);
            Ok(crate::store::Contract {
                function_id: function.id.clone(),
                digest: hex::encode(Sha256::digest(serde_json::to_vec(&contract)?)),
                required: required(&registration.app.id, function),
            })
        })
        .collect()
}
