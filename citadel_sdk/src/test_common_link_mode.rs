//! The link mode the shared suites build their nodes with. Production nodes are `Managed`
//! (`LinkManagerMode::production`), so that is what the suites run; `CITADEL_TEST_LINK_MODE=legacy`
//! runs the same suites under `Legacy`, which keeps the two modes' behaviour provably alike
//! until `Legacy` is deleted (§12.4).

use crate::prelude::LinkManagerMode;
use std::env::VarError;

/// The variable that selects the mode: `managed` or `legacy`.
pub const LINK_MODE_ENV: &str = "CITADEL_TEST_LINK_MODE";

/// The mode named by [`LINK_MODE_ENV`]. Unset means `managed`: a test default, because the
/// suite's job is to run what ships, and production ships `Managed`. Any other value fails the
/// test at once rather than quietly running one mode.
pub fn link_mode() -> LinkManagerMode {
    named_link_mode(std::env::var(LINK_MODE_ENV).as_deref()).expect("an unusable link mode")
}

/// The mode a value of [`LINK_MODE_ENV`] names, or why it names none.
fn named_link_mode(value: Result<&str, &VarError>) -> Result<LinkManagerMode, String> {
    match value {
        Ok("legacy") => Ok(LinkManagerMode::Legacy),
        Ok("managed") | Err(VarError::NotPresent) => {
            Ok(LinkManagerMode::production().expect("the production link policy is valid"))
        }
        other => Err(format!(
            "{LINK_MODE_ENV} must be `managed` or `legacy`, not {other:?}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_and_managed_name_the_production_mode() {
        for value in [Err(&VarError::NotPresent), Ok("managed")] {
            let mode = named_link_mode(value).expect("a managed mode");
            assert!(mode.managed().is_some(), "{value:?} did not name Managed");
        }
    }

    #[test]
    fn legacy_names_the_legacy_mode() {
        let mode = named_link_mode(Ok("legacy")).expect("the legacy mode");
        assert!(mode.managed().is_none());
    }

    #[test]
    fn any_other_value_is_refused_by_name() {
        let refused = named_link_mode(Ok("Managed")).expect_err("a refusal");
        assert!(refused.contains("\"Managed\""), "{refused}");
        let not_unicode = VarError::NotUnicode(std::ffi::OsString::from("x"));
        assert!(named_link_mode(Err(&not_unicode)).is_err());
    }
}
