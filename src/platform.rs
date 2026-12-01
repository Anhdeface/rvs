//! Cross-platform host primitives shared by the rvs engine.
//!
//! The engine is developed primarily on Linux, but the same binary must run
//! unchanged on Windows. Every host-specific concern (process-tree termination,
//! the null device, home directory resolution and executable lookup) is
//! centralized here so the rest of the codebase stays platform-agnostic.
//!
//! Linux behaviour is preserved bit-for-bit: the Unix branches below are the
//! original implementations, and the Windows branches are additive.

use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::{Command, Stdio};

/// Path of the operating system's null device.
///
/// Used to neutralise radare2 configuration files so the engine always starts
/// from a deterministic, configuration-free state.
pub fn null_device() -> &'static str {
    if cfg!(windows) {
        "NUL"
    } else {
        "/dev/null"
    }
}

/// Resolves the current user's home directory.
///
/// On Windows `HOME` is frequently unset (Git Bash sets it, PowerShell does
/// not), so `USERPROFILE` is consulted as a fallback.
pub fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

/// Candidate file names for an executable with the given base name.
///
/// Windows resolves executables through PATHEXT, so a bare `java` does not
/// match `java.exe` on disk. The suffix list keeps discovery working on both
/// platforms without duplicating lookup logic.
pub fn executable_names(base: &str) -> Vec<String> {
    if cfg!(windows) {
        vec![
            base.to_string(),
            format!("{base}.exe"),
            format!("{base}.bat"),
            format!("{base}.cmd"),
        ]
    } else {
        vec![base.to_string()]
    }
}

/// Resolves an executable inside a single directory, trying every known suffix.
pub fn resolve_executable_in(dir: &Path, base: &str) -> Option<PathBuf> {
    for name in executable_names(base) {
        let candidate = dir.join(&name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Resolves an executable across every directory listed in `PATH`.
pub fn resolve_executable_on_path(base: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if let Some(found) = resolve_executable_in(&dir, base) {
            return Some(found);
        }
    }
    None
}

/// Terminates a process together with its entire descendant tree.
///
/// On Unix this signals the process group (`kill(-pgid, SIGKILL)`), matching the
/// original behaviour. On Windows there is no process group signal, so the
/// `taskkill` tree walker is used instead. Killing only the direct child would
/// leave orphaned radare2 grandchildren behind.
pub fn kill_process_tree(pid: u32) {
    if pid == 0 {
        return;
    }

    #[cfg(unix)]
    {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        const SIGKILL: i32 = 9;
        // Negative PID targets the process group created via `process_group(0)`.
        unsafe {
            kill(-(pid as i32), SIGKILL);
        }
    }

    #[cfg(windows)]
    {
        // `/T` terminates child processes, `/F` forces termination.
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Expands a simple `*` wildcard segment within a directory.
///
/// Used to locate JDK installations under well-known Windows directories
/// (e.g. `C:\Program Files\Eclipse Adoptium\*\bin\java.exe`).
pub fn expand_wildcard_segment(parent: &Path, pattern: &str) -> Vec<PathBuf> {
    let mut matches = Vec::new();
    let Ok(entries) = std::fs::read_dir(parent) else {
        return matches;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if glob_match(pattern, &name) {
            matches.push(entry.path());
        }
    }
    matches.sort();
    matches
}

/// Minimal glob matcher supporting a single trailing `*` wildcard segment.
fn glob_match(pattern: &str, text: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => text.starts_with(prefix),
        None => pattern == text,
    }
}

/// Collects Windows JDK installation roots from well-known directories.
///
/// Returns an empty list on non-Windows platforms.
pub fn windows_jdk_roots() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let mut roots = Vec::new();
        let program_files = std::env::var_os("ProgramFiles").map(PathBuf::from);
        let program_files_x86 = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from);
        let local_appdata = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);

        let mut vendor_dirs: Vec<PathBuf> = Vec::new();
        for base in [program_files, program_files_x86].into_iter().flatten() {
            vendor_dirs.push(base.join("Java"));
            vendor_dirs.push(base.join("Eclipse Adoptium"));
            vendor_dirs.push(base.join("Microsoft"));
            vendor_dirs.push(base.join("Zulu"));
            vendor_dirs.push(base.join("BellSoft"));
        }
        if let Some(local) = local_appdata {
            vendor_dirs.push(local.join("Programs"));
        }

        for vendor in vendor_dirs {
            if !vendor.is_dir() {
                continue;
            }
            for child in expand_wildcard_segment(&vendor, "*") {
                roots.push(child.join("bin"));
            }
        }
        roots
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_null_device_matches_platform() {
        if cfg!(windows) {
            assert_eq!(null_device(), "NUL");
        } else {
            assert_eq!(null_device(), "/dev/null");
        }
    }

    #[test]
    fn test_executable_names_include_platform_suffixes() {
        let names = executable_names("java");
        if cfg!(windows) {
            assert!(names.contains(&"java.exe".to_string()));
        } else {
            assert_eq!(names, vec!["java".to_string()]);
        }
    }

    #[test]
    fn test_resolve_executable_in_finds_platform_binary() {
        let dir = tempfile::tempdir().unwrap();
        let base = "rvs_probe_tool";
        let name = if cfg!(windows) {
            format!("{base}.exe")
        } else {
            base.to_string()
        };
        std::fs::write(dir.path().join(&name), b"x").unwrap();
        assert!(resolve_executable_in(dir.path(), base).is_some());
        assert!(resolve_executable_in(dir.path(), "rvs_absent_tool").is_none());
    }

    #[test]
    fn test_glob_match_prefix_semantics() {
        assert!(glob_match("jdk*", "jdk-21"));
        assert!(!glob_match("jdk*", "java-21"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exact", "other"));
    }

    #[test]
    fn test_home_dir_is_discoverable() {
        // Some CI sandboxes strip HOME; the assertion stays permissive.
        if let Some(home) = home_dir() {
            assert!(home.is_absolute());
        }
    }
}
