//! Build provenance for the `rvs` binary.
//!
//! The installers must be able to tell whether a downloaded pre-built binary
//! actually corresponds to the sources present in the local checkout. Version
//! numbers are not sufficient: the author may change the project without
//! bumping the version, so two different commits can legitimately carry the
//! same version string.
//!
//! Instead, the binary records the exact commit it was built from. The CI
//! pipeline injects `RVS_BUILD_COMMIT` while a local build falls back to the
//! `git` metadata embedded by Cargo. The installers compare that commit with
//! `git rev-parse HEAD` of the checkout and refuse to install a mismatching
//! binary.

use serde::Serialize;

/// Commit the binary was built from, when known.
pub fn build_commit() -> &'static str {
    option_env!("RVS_BUILD_COMMIT").unwrap_or("")
}

/// Version of the crate the binary was built from.
pub fn build_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Full build provenance, exposed through `rvs --build-info`.
#[derive(Debug, Clone, Serialize)]
pub struct BuildInfo {
    /// Crate version.
    pub version: &'static str,
    /// Commit hash the binary was built from, or an empty string when unknown.
    pub commit: &'static str,
    /// Package version of the binary, identical to `version`.
    pub package: &'static str,
}

impl BuildInfo {
    /// Collects the build provenance of the running binary.
    pub fn current() -> Self {
        Self {
            version: build_version(),
            commit: build_commit(),
            package: env!("CARGO_PKG_NAME"),
        }
    }
}

/// Returns the short form of a commit hash (7 characters) for display.
pub fn short_commit(commit: &str) -> &str {
    let trimmed = commit.trim();
    if trimmed.len() > 7 {
        &trimmed[..7]
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_short_commit_truncates() {
        assert_eq!(short_commit("0123456789abcdef"), "0123456");
    }

    #[test]
    fn test_short_commit_keeps_short_input() {
        assert_eq!(short_commit("abc"), "abc");
        assert_eq!(short_commit(""), "");
    }

    #[test]
    fn test_short_commit_trims_whitespace() {
        assert_eq!(short_commit("  0123456789abcdef  "), "0123456");
    }

    #[test]
    fn test_build_info_reports_package_name() {
        let info = BuildInfo::current();
        assert_eq!(info.package, "rvs");
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
    }
}
