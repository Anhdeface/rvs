//! Injects the source commit into the binary at build time.
//!
//! The CI pipeline sets `RVS_BUILD_COMMIT` explicitly. For local builds the
//! commit is resolved from the git checkout instead, so a locally built
//! binary still carries usable provenance and the installers can verify it
//! against `git rev-parse HEAD`.
//!
//! Nothing is injected when the source tree is not a git checkout, for example
//! when building from a published source tarball. The installers then treat
//! the commit as unknown and fall back to a local build.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=RVS_BUILD_COMMIT");
    println!("cargo:rerun-if-changed=build.rs");

    // Re-run whenever the checkout points at another commit so the injected
    // hash never goes stale. Tracking only `.git/HEAD` is not enough: while
    // a branch is checked out, that file keeps the same content and only
    // the ref below it moves.
    for path in git_tracking_paths() {
        println!("cargo:rerun-if-changed={}", path.display());
    }

    // An explicit value always wins.
    if let Ok(commit) = std::env::var("RVS_BUILD_COMMIT") {
        let commit = commit.trim();
        if !commit.is_empty() {
            println!("cargo:rustc-env=RVS_BUILD_COMMIT={commit}");
            return;
        }
    }

    // Otherwise resolve the commit from the local git checkout.
    let output = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output();

    if let Ok(output) = output {
        if output.status.success() {
            let commit = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !commit.is_empty() {
                println!("cargo:rustc-env=RVS_BUILD_COMMIT={commit}");
            }
        }
    }
}

/// Paths whose modification means the checkout may have moved to another
/// commit.
///
/// The git directory is resolved through `git rev-parse --git-dir` so linked
/// worktrees, where `.git` is a file rather than a directory, are handled as
/// well. Missing paths are still reported: Cargo tracks them and re-runs the
/// build script once they appear.
fn git_tracking_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();

    let output = Command::new("git")
        .args(["rev-parse", "--git-dir"])
        .output();

    let git_dir = match output {
        Ok(output) if output.status.success() => {
            let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if raw.is_empty() {
                return paths;
            }
            let path = PathBuf::from(&raw);
            if path.is_absolute() {
                path
            } else {
                match std::env::current_dir() {
                    Ok(cwd) => cwd.join(path),
                    Err(_) => path,
                }
            }
        }
        _ => return paths,
    };

    paths.push(git_dir.join("HEAD"));
    paths.push(git_dir.join("packed-refs"));

    // The loose refs live in `refs/`, one file per branch. Tracking the tree
    // alone is not enough because editing a ref file leaves the directory
    // mtime untouched, so every ref file is tracked explicitly.
    let refs = git_dir.join("refs");
    paths.push(refs.clone());
    collect_files(&refs, &mut paths);

    paths
}

/// Appends every file below `dir` to `paths`.
fn collect_files(dir: &Path, paths: &mut Vec<PathBuf>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, paths);
        } else {
            paths.push(path);
        }
    }
}
