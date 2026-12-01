#[cfg(unix)]
use std::io::Read;
use std::process::Command;
use std::time::Duration;
use serde::de::DeserializeOwned;
use crate::error::AppError;
use crate::frida::detect::is_r2frida_available;
use crate::platform::{kill_process_tree, null_device};
use crate::r2::driver::sanitize_terminal_output;
use crate::r2::R2Driver;

#[cfg(unix)]
use std::os::unix::process::CommandExt;

/// Sentinel printed after the requested command so the driver can detect that
/// the payload is complete even when the radare2 process lingers on shutdown.
///
/// The Windows radare2 build blocks for roughly 30 seconds while detaching
/// from the frida agent, even though the command output has already been
/// produced. Emitting a unique marker lets the Windows path terminate the
/// child as soon as the payload is complete instead of waiting for the full
/// timeout.
#[cfg(windows)]
const COMPLETION_MARKER: &str = "RVS_FRIDA_DONE_9f3a2c7e";

/// Stateless subprocess driver for radare2 with r2frida dynamic instrumentation.
#[derive(Debug, Clone)]
pub struct FridaDriver {
    pub target_uri: String,
    pub quiet: bool,
    pub timeout: Duration,
}

impl FridaDriver {
    /// Creates a new FridaDriver for the target URI.
    /// Returns R2FridaNotInstalled if the r2frida plugin is missing.
    pub fn new(target_uri: impl Into<String>, quiet: bool) -> Result<Self, AppError> {
        let uri = target_uri.into();
        let trimmed = uri.trim();
        if trimmed.is_empty() {
            return Err(AppError::InvalidArgument("Target URI or PID cannot be empty".to_string()));
        }

        if let Some(stripped) = trimmed.strip_prefix("frida://") {
            let remainder = stripped.trim_matches('/');
            if remainder.is_empty() {
                return Err(AppError::R2FridaNotInstalled(
                    "Frida URI must specify a target (e.g. 'frida://1234' or 'frida://attach/local//<proc>')".to_string(),
                ));
            }
        }

        if !is_r2frida_available() {
            return Err(AppError::R2FridaNotInstalled(
                "io_frida plugin not found via Loj or plugin search paths".to_string(),
            ));
        }

        Ok(Self {
            target_uri: uri,
            quiet,
            timeout: Duration::from_secs(30),
        })
    }

    /// Sets the timeout for Frida driver operations.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Builds the base radare2 command configured for r2frida plugin loading.
    fn build_base_command(&self) -> Command {
        let mut cmd = Command::new("radare2");
        cmd.arg("-N")
            .arg("-q")
            .arg("-e").arg("scr.color=0")
            .arg("-e").arg("scr.interactive=0")
            .arg("-e").arg("scr.prompt=0")
            .arg("-e").arg("scr.utf8=0")
            .arg("-e").arg("cfg.fortunes=0")
            .arg("-e").arg("cfg.plugins=true"); // CRITICAL: Plugin loading enabled!

        cmd.env("TERM", "dumb")
            .env("NO_COLOR", "1")
            .env_remove("R2_NOPLUGINS") // CRITICAL: Omit R2_NOPLUGINS!
            .env("RADARE2_RCFILE", null_device())
            .env("R2_RCFILE", null_device())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        cmd
    }

    /// Executes a Frida command via radare2 subprocess and returns stdout string.
    pub fn cmd(&self, frida_cmd: &str) -> Result<String, AppError> {
        self.run_command(frida_cmd, None)
    }

    /// Executes a JavaScript snippet inside the frida agent and returns the
    /// raw stdout.
    ///
    /// The snippet is transferred as a `String.fromCharCode(...)` payload
    /// wrapped in an `eval(...)` call. Passing the code inline would break,
    /// because radare2 splits `-c` payloads on `;` — the statement separator is
    /// also valid JavaScript, so any multi-statement snippet would be shredded
    /// into separate radare2 commands. Encoding the snippet as character
    /// codes keeps every radare2 metacharacter out of the command line.
    pub fn cmd_eval_js(&self, js_code: &str) -> Result<String, AppError> {
        self.run_command("", Some(js_code))
    }

    /// Runs a radare2 command, optionally substituting a JavaScript snippet
    /// evaluated inside the frida agent.
    fn run_command(&self, frida_cmd: &str, js_code: Option<&str>) -> Result<String, AppError> {
        let mut cmd = self.build_base_command();

        match js_code {
            Some(code) => {
                cmd.arg("-c").arg(format!(":eval eval(String.fromCharCode({}))", encode_js(code)));
            }
            None => {
                let trimmed = frida_cmd.trim();
                let formatted = if trimmed.starts_with(':') || trimmed.starts_with('=') {
                    trimmed.to_string()
                } else {
                    format!(":{}", trimmed)
                };
                cmd.arg("-c").arg(&formatted);
            }
        }

        // On Windows the completion marker is appended so the driver can cut
        // the lingering detach short. Unix keeps the original single-command
        // invocation unchanged.
        #[cfg(windows)]
        cmd.arg("-c").arg(format!("echo {COMPLETION_MARKER}"));

        cmd.arg(&self.target_uri);

        let result = execute_subprocess_with_timeout(cmd, self.timeout);

        let (status, stdout_bytes, stderr_bytes) = result?;

        // Strip the Windows completion marker from the payload.
        #[cfg(windows)]
        let stdout_bytes = {
            let text = String::from_utf8_lossy(&stdout_bytes).to_string();
            let cleaned = text
                .lines()
                .filter(|line| !line.trim().contains(COMPLETION_MARKER))
                .collect::<Vec<_>>()
                .join("\n");
            cleaned.into_bytes()
        };

        let stdout = sanitize_terminal_output(&String::from_utf8_lossy(&stdout_bytes));
        let stderr = sanitize_terminal_output(&String::from_utf8_lossy(&stderr_bytes));

        // The Windows radare2 build emits a spurious console-pipe diagnostic
        // when it starts with the null device configured as the rc file. It is
        // unrelated to the frida command and would otherwise pollute the
        // payload.
        let stdout = strip_windows_console_noise(&stdout);
        let stderr = strip_windows_console_noise(&stderr);

        let combined = format!("{}\n{}", stdout, stderr);

        if combined.contains("Cannot open 'frida://") || combined.contains("io_frida") {
            return Err(AppError::R2FridaNotInstalled(
                "Cannot open frida URI. Ensure io_frida plugin is installed.".to_string(),
            ));
        }

        if combined.contains("Permission denied")
            || combined.contains("Operation not permitted")
            || combined.contains("requires root")
            || combined.contains("CAP_SYS_PTRACE")
        {
            let reason = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            return Err(AppError::PermissionDenied(format!(
                "Permission denied attaching to target '{}': {}",
                self.target_uri, reason
            )));
        }

        if !status.success() {
            let reason = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                stdout.trim().to_string()
            };
            return Err(AppError::FridaAttachFailed {
                target: self.target_uri.clone(),
                reason,
            });
        }

        let output = if stdout.trim().is_empty() && !stderr.trim().is_empty() {
            stderr
        } else {
            stdout
        };

        Ok(output)
    }

    /// Executes a Frida command and deserializes the JSON output.
    pub fn cmdj<T: DeserializeOwned>(&self, frida_cmd: &str) -> Result<T, AppError> {
        let raw = self.cmd(frida_cmd)?;
        R2Driver::parse_json(&raw)
    }
}

/// Removes the console-pipe diagnostic emitted by the Windows radare2 build.
///
/// The build tries to reopen `/dev/null` for its console pipe, which does not
/// exist on Windows, and reports the failure on stderr. The message carries no
/// information about the frida command itself.
#[cfg(windows)]
fn strip_windows_console_noise(text: &str) -> String {
    text.lines()
        .filter(|line| !line.contains("ConsPipe cannot open file"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// On Unix the radare2 build has no such diagnostic, so the text is returned
/// unchanged.
#[cfg(not(windows))]
fn strip_windows_console_noise(text: &str) -> String {
    text.to_string()
}

/// Encodes a JavaScript snippet as a comma-separated list of character codes.
///
/// The result is meant to be consumed by `String.fromCharCode(...)`, which
/// rebuilds the snippet inside the frida agent at runtime. Encoding sidesteps
/// every radare2 command-line metacharacter, most importantly the `;`
/// statement separator that would otherwise split the payload into several
/// unrelated radare2 commands.
fn encode_js(code: &str) -> String {
    code.encode_utf16()
        .map(|unit| unit.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Executes a subprocess with concurrent stdout/stderr reading and a timeout watchdog.
///
/// On Windows the stdout stream is polled for the completion marker so the
/// child can be terminated as soon as the payload is complete. The Windows
/// radare2 build blocks for roughly 30 seconds while detaching from the frida
/// agent, even though the command output was produced in under a second; the
/// marker lets the driver cut that linger short. The Unix path is unchanged and
/// simply waits for the process to exit.
fn execute_subprocess_with_timeout(
    mut cmd: Command,
    timeout: Duration,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), AppError> {
    #[cfg(unix)]
    cmd.process_group(0);

    // `mut` is required by the Unix branch, which takes the stdout/stderr
    // handles out of the child process.
    #[allow(unused_mut)]
    let mut child = cmd.spawn().map_err(|e| {
        AppError::R2ExecutionError(format!("Failed to spawn radare2 frida subprocess: {e}"))
    })?;

    #[cfg(windows)]
    {
        return execute_windows_marker_aware(child, timeout);
    }

    #[cfg(unix)]
    {
        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();

        let stdout_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stdout_pipe.take() {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        });

        let stderr_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stderr_pipe.take() {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        });

        let start = std::time::Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        kill_process_tree(child.id());
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err(AppError::Timeout(format!(
                            "Frida subprocess timed out after {}s",
                            timeout.as_secs()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    kill_process_tree(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(AppError::R2ExecutionError(format!(
                        "Error waiting for frida subprocess: {e}"
                    )));
                }
            }
        };

        let stdout_bytes = stdout_handle.join().unwrap_or_default();
        let stderr_bytes = stderr_handle.join().unwrap_or_default();

        Ok((status, stdout_bytes, stderr_bytes))
    }
}

/// Windows-specific execution path: reads stdout incrementally and terminates
/// the radare2 child as soon as the completion marker appears.
///
/// The Windows radare2 build hangs for roughly 30 seconds while detaching from
/// the frida agent. Waiting for the natural exit would waste that time on every
/// single frida command, so the child is killed once the marker confirms the
/// payload is complete.
#[cfg(windows)]
fn execute_windows_marker_aware(
    mut child: std::process::Child,
    timeout: Duration,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), AppError> {
    use std::io::Read;
    use std::os::windows::process::ExitStatusExt;
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    // The readers publish into shared buffers instead of returning their
    // result through the join handle. The frida agent spawned by radare2 keeps
    // the inherited pipe handles open for roughly 30 seconds, so joining the
    // reader threads would block for that whole time even though the payload
    // was already delivered. Snapshotting the shared buffers sidesteps that.
    let stdout_buf = Arc::new(Mutex::new(Vec::new()));
    let stderr_buf = Arc::new(Mutex::new(Vec::new()));

    let stdout_sink = Arc::clone(&stdout_buf);
    let stderr_sink = Arc::clone(&stderr_buf);

    let stderr_handle = std::thread::spawn(move || {
        let mut chunk = vec![0u8; 4096];
        if let Some(mut pipe) = stderr_pipe.take() {
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Ok(mut sink) = stderr_sink.lock() {
                            sink.extend_from_slice(&chunk[..n]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    });

    let marker = COMPLETION_MARKER.as_bytes();

    // The stdout reader owns the pipe and reports the marker sighting through
    // a channel so the watchdog can react without racing on the buffer.
    let (marker_tx, marker_rx) = mpsc::channel::<()>();
    let stdout_handle = std::thread::spawn(move || {
        let mut chunk = vec![0u8; 4096];
        if let Some(mut pipe) = stdout_pipe.take() {
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut found = false;
                        if let Ok(mut sink) = stdout_sink.lock() {
                            sink.extend_from_slice(&chunk[..n]);
                            found = sink.windows(marker.len()).any(|w| w == marker);
                        }
                        if found {
                            let _ = marker_tx.send(());
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    });

    let start = std::time::Instant::now();
    let mut marker_seen = false;
    let dbg = std::env::var("RVS_DEBUG_FRIDA").is_ok();

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if marker_rx.try_recv().is_ok() {
                    marker_seen = true;
                    if dbg {
                        eprintln!("[rvs-frida] marker seen at {:?}", start.elapsed());
                    }
                    // The payload is complete; the lingering detach is not
                    // worth waiting for.
                    kill_process_tree(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                    if dbg {
                        eprintln!("[rvs-frida] child reaped at {:?}", start.elapsed());
                    }
                    break None;
                }
                if start.elapsed() >= timeout {
                    if dbg {
                        eprintln!("[rvs-frida] TIMEOUT at {:?}", start.elapsed());
                    }
                    kill_process_tree(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(AppError::Timeout(format!(
                        "Frida subprocess timed out after {}s",
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                kill_process_tree(child.id());
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(AppError::R2ExecutionError(format!(
                    "Error waiting for frida subprocess: {e}"
                )));
            }
        }
    };

    if marker_seen {
        // Give the stderr reader a brief moment to flush the tail of the
        // radare2 diagnostics before the snapshot is taken.
        std::thread::sleep(Duration::from_millis(50));
    }

    let stdout_bytes = stdout_buf.lock().map(|b| b.clone()).unwrap_or_default();
    let stderr_bytes = stderr_buf.lock().map(|b| b.clone()).unwrap_or_default();

    if marker_seen {
        // The reader threads are detached on purpose: the frida agent keeps
        // the inherited pipe handles open for another ~30 seconds, so joining
        // them would defeat the whole early-exit optimisation.
        drop(stdout_handle);
        drop(stderr_handle);
    } else {
        let _ = stdout_handle.join();
        let _ = stderr_handle.join();
    }

    if dbg {
        eprintln!("[rvs-frida] pipes snapshotted at {:?}", start.elapsed());
    }

    // When the marker confirmed completion the child was terminated on
    // purpose, so the exit status carries no meaning; report success.
    let status = match (marker_seen, status) {
        (true, _) => std::process::ExitStatus::from_raw(0),
        (false, Some(status)) => status,
        (false, None) => std::process::ExitStatus::from_raw(1),
    };

    Ok((status, stdout_bytes, stderr_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_frida_driver_new_empty_target_fails() {
        let err = FridaDriver::new("", false).unwrap_err();
        assert!(matches!(err, AppError::InvalidArgument(_)));
        let err2 = FridaDriver::new("   ", false).unwrap_err();
        assert!(matches!(err2, AppError::InvalidArgument(_)));
    }

    #[test]
    fn test_frida_driver_new_bare_frida_uri_fails() {
        let err = FridaDriver::new("frida://", false).unwrap_err();
        assert!(matches!(err, AppError::R2FridaNotInstalled(_)));
        let err2 = FridaDriver::new("frida:///", false).unwrap_err();
        assert!(matches!(err2, AppError::R2FridaNotInstalled(_)));
    }
}
