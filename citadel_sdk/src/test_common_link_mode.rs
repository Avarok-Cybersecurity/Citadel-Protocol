//! The link mode the shared suites build their nodes with. Production nodes are `Managed`
//! (`LinkManagerMode::production`), so that is what the suites run; `CITADEL_TEST_LINK_MODE=legacy`
//! runs the same suites under `Legacy`, which keeps the two modes' behaviour provably alike
//! until `Legacy` is deleted (§12.4).

use crate::prelude::LinkManagerMode;

/// The variable that selects the mode: `managed` or `legacy`.
pub const LINK_MODE_ENV: &str = "CITADEL_TEST_LINK_MODE";

/// The mode named by [`LINK_MODE_ENV`]. Unset means `managed`: a test default, because the
/// suite's job is to run what ships, and production ships `Managed`. Any other value fails the
/// test at once rather than quietly running one mode.
pub fn link_mode() -> LinkManagerMode {
    match std::env::var(LINK_MODE_ENV).as_deref() {
        Ok("legacy") => LinkManagerMode::Legacy,
        Ok("managed") | Err(std::env::VarError::NotPresent) => {
            LinkManagerMode::production().expect("the production link policy is valid")
        }
        other => panic!("{LINK_MODE_ENV} must be `managed` or `legacy`, not {other:?}"),
    }
}
