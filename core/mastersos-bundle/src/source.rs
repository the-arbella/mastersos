//! The source commit a binary was built from, shown by `--version` of `arbella-os` and `mastersos-agent`.
//!
//! Set by `MASTERSOS_SOURCE_COMMIT` at build time (40 lowercase hex digits; the `linux-bins` labtest build sets
//! it from `.source-commit`, written by `tools/e2e/stamp-source.sh`); every other build says `unknown`. A test
//! harness that runs these binaries against a protocol script checks the commit (platform's mastersos-e2e suite).

/// The commit, or `unknown`.
pub const SOURCE_COMMIT: &str = match option_env!("MASTERSOS_SOURCE_COMMIT") {
    Some(c) => c,
    None => UNKNOWN,
};

/// What an unstamped build says.
pub const UNKNOWN: &str = "unknown";

// A malformed stamp fails the build, not the harness.
const _: () = assert!(
    commit_ok(SOURCE_COMMIT),
    "MASTERSOS_SOURCE_COMMIT must be 40 lowercase hex digits"
);

/// `unknown`, or 40 lowercase hex digits.
pub const fn commit_ok(c: &str) -> bool {
    let b = c.as_bytes();
    if b.len() == UNKNOWN.len() {
        let u = UNKNOWN.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] != u[i] {
                return false;
            }
            i += 1;
        }
        return true;
    }
    if b.len() != 40 {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        if !matches!(b[i], b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
        i += 1;
    }
    true
}

/// The `--version` text after the program's name: `<package version> (source <commit>)`.
pub fn version(package_version: &str) -> &'static str {
    Box::leak(format!("{package_version} (source {SOURCE_COMMIT})").into_boxed_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_ok_takes_unknown_or_a_full_lowercase_sha() {
        assert!(commit_ok("unknown"));
        assert!(commit_ok("5141fb09aa5141fb09aa5141fb09aa5141fb09aa"));
        assert!(!commit_ok(""));
        assert!(!commit_ok("5141fb09"));
        assert!(!commit_ok("5141FB09AA5141fb09aa5141fb09aa5141fb09aa"));
        assert!(!commit_ok("5141fb09aa5141fb09aa5141fb09aa5141fb09ag"));
        assert!(!commit_ok("unknowN"));
        assert!(!commit_ok("5141fb09aa5141fb09aa5141fb09aa5141fb09aa\n"));
    }

    #[test]
    fn version_names_the_source_commit() {
        assert_eq!(version("1.2.3"), format!("1.2.3 (source {SOURCE_COMMIT})"));
    }
}
